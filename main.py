from kivy.app import App
from kivy.uix.boxlayout import BoxLayout
from kivy.uix.button import Button
from kivy.uix.textinput import TextInput
from kivy.uix.label import Label
from kivy.uix.scrollview import ScrollView
from kivy.uix.filechooser import FileChooserListView
from kivy.uix.popup import Popup
import json
import os
import struct
import gzip
import zlib
import time

TYPE_INFO = {
    "u8": {"fmt": "B", "size": 1, "signed": False},
    "s8": {"fmt": "b", "size": 1, "signed": True},
    "u16": {"fmt": "H", "size": 2, "signed": False},
    "s16": {"fmt": "h", "size": 2, "signed": True},
    "u32": {"fmt": "I", "size": 4, "signed": False},
    "s32": {"fmt": "i", "size": 4, "signed": True},
    "u64": {"fmt": "Q", "size": 8, "signed": False},
    "s64": {"fmt": "q", "size": 8, "signed": True},
    "float": {"fmt": "f", "size": 4, "signed": True},
    "double": {"fmt": "d", "size": 8, "signed": True},
}

def is_save_likely(raw: bytes) -> str:
    """简易识别 SLG save 文件特征"""
    try:
        gzip.decompress(raw)
        return "gzip 压缩存档"
    except Exception:
        pass
    try:
        txt = raw.decode("utf-8", errors="ignore")
        if "{" in txt and "}" in txt:
            return "疑似 JSON 存档"
        if "<" in txt and ">" in txt:
            return "疑似 XML 存档"
    except Exception:
        pass
    return "二进制存档（可能 XOR / 自定义加密）"

class MainLayout(BoxLayout):
    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.orientation = "vertical"
        self.spacing = 4
        self.padding = 8

        self.file_path = ""
        self.raw_data = b""
        self.decrypted_data = b""
        self.file_type = None
        self.xor_key = None
        self.last_search_list = []
        self.scan_candidates = []
        self.endian = "<"

        self.info_label = Label(text="未加载 save 文件", size_hint_y=0.06)
        self.add_widget(self.info_label)

        btn_select = Button(text="选择 save 文件", size_hint_y=0.07)
        btn_select.bind(on_press=self.open_file_chooser)
        self.add_widget(btn_select)

        btn_crack = Button(text="简易解密 XOR+GZIP", size_hint_y=0.07)
        btn_crack.bind(on_press=self.try_decrypt)
        self.add_widget(btn_crack)

        btn_reset_dec = Button(text="重置解密", size_hint_y=0.07)
        btn_reset_dec.bind(on_press=self.reset_decrypt)
        self.add_widget(btn_reset_dec)

        endian_box = BoxLayout(size_hint_y=0.07)
        btn_le = Button(text="小端")
        btn_be = Button(text="大端")
        btn_le.bind(on_press=lambda x: self.set_endian("<"))
        btn_be.bind(on_press=lambda x: self.set_endian(">"))
        endian_box.add_widget(btn_le)
        endian_box.add_widget(btn_be)
        self.add_widget(endian_box)

        self.search_input = TextInput(hint_text="搜索值", multiline=False, size_hint_y=0.07)
        self.add_widget(self.search_input)

        search_row1 = BoxLayout(size_hint_y=0.07)
        for t in ("u8", "s8", "u16", "s16"):
            b = Button(text=t)
            b.bind(on_press=lambda inst, typ=t: self.search_by_type(typ))
            search_row1.add_widget(b)
        self.add_widget(search_row1)

        search_row2 = BoxLayout(size_hint_y=0.07)
        for t in ("u32", "s32", "u64", "s64"):
            b = Button(text=t)
            b.bind(on_press=lambda inst, typ=t: self.search_by_type(typ))
            search_row2.add_widget(b)
        self.add_widget(search_row2)

        search_row3 = BoxLayout(size_hint_y=0.07)
        for t in ("float", "double"):
            b = Button(text=t)
            b.bind(on_press=lambda inst, typ=t: self.search_by_type(typ))
            search_row3.add_widget(b)
        self.add_widget(search_row3)

        scan_sel_box = BoxLayout(size_hint_y=0.07)
        self.scan_type_input = TextInput(hint_text="增量扫描类型", text="u32", multiline=False)
        btn_scan_first = Button(text="首次扫描")
        btn_inc_more = Button(text="变大")
        btn_inc_less = Button(text="变小")
        btn_inc_same = Button(text="不变")
        btn_scan_first.bind(on_press=self.scan_first_pass)
        btn_inc_more.bind(on_press=lambda x: self.scan_filter("more"))
        btn_inc_less.bind(on_press=lambda x: self.scan_filter("less"))
        btn_inc_same.bind(on_press=lambda x: self.scan_filter("same"))
        scan_sel_box.add_widget(self.scan_type_input)
        scan_sel_box.add_widget(btn_scan_first)
        scan_sel_box.add_widget(btn_inc_more)
        scan_sel_box.add_widget(btn_inc_less)
        scan_sel_box.add_widget(btn_inc_same)
        self.add_widget(scan_sel_box)

        ts_pb_box = BoxLayout(size_hint_y=0.07)
        btn_ts_scan = Button(text="扫描时间戳")
        btn_ts_set = Button(text="时间戳→现在")
        btn_pb_scan = Button(text="简易PB扫描")
        btn_ts_scan.bind(on_press=self.scan_timestamp)
        btn_ts_set.bind(on_press=self.set_ts_now)
        btn_pb_scan.bind(on_press=self.scan_protobuf)
        ts_pb_box.add_widget(btn_ts_scan)
        ts_pb_box.add_widget(btn_ts_set)
        ts_pb_box.add_widget(btn_pb_scan)
        self.add_widget(ts_pb_box)

        self.offset_input = TextInput(hint_text="偏移(0x/十进制)", multiline=False, size_hint_y=0.07)
        self.val_input = TextInput(hint_text="写入数值", multiline=False, size_hint_y=0.07)
        self.add_widget(self.offset_input)
        self.add_widget(self.val_input)

        write_row1 = BoxLayout(size_hint_y=0.07)
        for t in ("u8", "s8", "u16", "s16"):
            b = Button(text=f"写{t}")
            b.bind(on_press=lambda x, typ=t: self.write_offset_by_type(typ))
            write_row1.add_widget(b)
        self.add_widget(write_row1)

        write_row2 = BoxLayout(size_hint_y=0.07)
        for t in ("u32", "s32", "u64", "s64"):
            b = Button(text=f"写{t}")
            b.bind(on_press=lambda x, typ=t: self.write_offset_by_type(typ))
            write_row2.add_widget(b)
        self.add_widget(write_row2)

        batch_cfg_box = BoxLayout(size_hint_y=0.07)
        btn_batch_write = Button(text="批量写入")
        btn_savecfg = Button(text="保存配置")
        btn_loadcfg = Button(text="加载配置")
        btn_exportdec = Button(text="导出解密")
        btn_batch_write.bind(on_press=self.batch_write_list)
        btn_savecfg.bind(on_press=self.save_offset_config)
        btn_loadcfg.bind(on_press=self.load_offset_config)
        btn_exportdec.bind(on_press=self.export_decrypted)
        batch_cfg_box.add_widget(btn_batch_write)
        batch_cfg_box.add_widget(btn_savecfg)
        batch_cfg_box.add_widget(btn_loadcfg)
        batch_cfg_box.add_widget(btn_exportdec)
        self.add_widget(batch_cfg_box)

        tool_box = BoxLayout(size_hint_y=0.07)
        btn_crc = Button(text="CRC32")
        btn_hexview = Button(text="Hex预览")
        btn_save_text = Button(text="保存文本")
        btn_crc.bind(on_press=self.check_crc)
        btn_hexview.bind(on_press=self.show_hex)
        btn_save_text.bind(on_press=self.save_modify)
        tool_box.add_widget(btn_crc)
        tool_box.add_widget(btn_hexview)
        tool_box.add_widget(btn_save_text)
        self.add_widget(tool_box)

        scroll = ScrollView(size_hint_y=0.32)
        self.text_area = TextInput(text="", readonly=True, multiline=True)
        scroll.add_widget(self.text_area)
        self.add_widget(scroll)

    def set_endian(self, e):
        self.endian = e
        self.info_label.text = f"字节序：{'小端' if e == '<' else '大端'}"

    def open_file_chooser(self, instance):
        content = BoxLayout(orientation="vertical")
        fc = FileChooserListView(filters=["*"])
        btn_ok = Button(text="确定", size_hint_y=0.15)
        popup = Popup(title="选择 save 文件", content=content, size_hint=(0.95, 0.95))

        def on_ok(x):
            if fc.selection:
                self.load_file(fc.selection[0])
            popup.dismiss()
        btn_ok.bind(on_press=on_ok)
        content.add_widget(fc)
        content.add_widget(btn_ok)
        popup.open()

    def load_file(self, fp):
        self.file_path = fp
        try:
            ts = time.strftime("%Y%m%d_%H%M%S")
            bak_path = f"{fp}.bak_{ts}"
            with open(fp, "rb") as fi, open(bak_path, "wb") as fo:
                fo.write(fi.read())
        except Exception as e:
            self.info_label.text = f"警告：备份失败 {e}"
            return
        try:
            with open(fp, "rb") as f:
                self.raw_data = f.read()
        except Exception as e:
            self.info_label.text = f"读取失败：{e}"
            return
        self.decrypted_data = self.raw_data
        self.xor_key = None
        self.last_search_list.clear()
        self.scan_candidates.clear()
        hint = is_save_likely(self.raw_data)
        self.identify_file(self.raw_data)
        self.info_label.text = f"已加载，识别：{hint}"

    def reset_decrypt(self, instance):
        self.decrypted_data = self.raw_data
        self.xor_key = None
        self.last_search_list.clear()
        self.scan_candidates.clear()
        self.identify_file(self.raw_data)
        self.info_label.text = "已重置原始 save 文件"

    def identify_file(self, data):
        try:
            txt = data.decode("utf-8")
            try:
                json.loads(txt)
                self.file_type = "JSON"
                self.text_area.text = txt[:3000]
                return
            except Exception:
                pass
            if "<" in txt and ">" in txt:
                self.file_type = "XML/文本"
                self.text_area.text = txt[:3000]
                return
            self.file_type = "PlainText"
            self.text_area.text = txt[:3000]
        except UnicodeDecodeError:
            self.file_type = "Binary"
            self.text_area.text = "二进制 save，使用搜索、扫描功能"

    def try_decrypt(self, instance):
        data = self.raw_data
        try:
            decomp = gzip.decompress(data)
            self.decrypted_data = decomp
            self.info_label.text = "✅ gzip 解压成功"
            self.identify_file(self.decrypted_data)
            return
        except Exception:
            pass
        for k in range(0, 256):
            out = bytes(b ^ k for b in data)
            try:
                txt = out.decode("utf-8")
                if "{" in txt and "}" in txt:
                    self.decrypted_data = out
                    self.xor_key = k
                    self.info_label.text = f"✅ XOR 解密成功，密钥：{k}"
                    self.identify_file(self.decrypted_data)
                    return
            except Exception:
                continue
        self.info_label.text = "❌ 简易解密失败，不是简单 XOR/gzip"

    def parse_offset(self, s):
        s = s.strip()
        if s.lower().startswith("0x"):
            return int(s, 16)
        return int(s)

    def search_by_type(self, typ):
        if typ not in TYPE_INFO:
            self.info_label.text = "类型不存在"
            return
        try:
            target_text = self.search_input.text.strip()
            if typ in ("float", "double"):
                target = float(target_text)
            else:
                target = int(target_text)
        except Exception:
            self.info_label.text = "错误：输入数值无效"
            return
        info = TYPE_INFO[typ]
        fmt = self.endian + info["fmt"]
        sz = info["size"]
        data = self.decrypted_data
        hits = []
        for i in range(len(data) - sz + 1):
            try:
                val = struct.unpack(fmt, data[i:i+sz])[0]
            except Exception:
                continue
            if typ in ("float", "double"):
                if abs(val - target) < 0.0001:
                    hits.append({"offset": i, "type": typ, "note": ""})
            else:
                if val == target:
                    hits.append({"offset": i, "type": typ, "note": ""})
        self.last_search_list = hits
        preview = ",".join(str(h["offset"]) for h in hits[:8])
        self.info_label.text = f"{typ} 匹配：{preview}" if hits else f"{typ} 未找到"

    def scan_first_pass(self, instance):
        typ = self.scan_type_input.text.strip()
        if typ not in TYPE_INFO:
            self.info_label.text = "扫描类型非法"
            return
        info = TYPE_INFO[typ]
        fmt = self.endian + info["fmt"]
        sz = info["size"]
        data = self.decrypted_data
        self.scan_candidates.clear()
        for i in range(len(data) - sz + 1):
            try:
                v = struct.unpack(fmt, data[i:i+sz])[0]
            except Exception:
                continue
            self.scan_candidates.append({"offset": i, "type": typ, "val": v})
        self.info_label.text = f"首次扫描完成，候选数量：{len(self.scan_candidates)}"

    def scan_filter(self, mode):
        if not self.scan_candidates:
            self.info_label.text = "先执行【首次扫描】"
            return
        data = self.decrypted_data
        new_cand = []
        for item in self.scan_candidates:
            off = item["offset"]
            typ = item["type"]
            info = TYPE_INFO[typ]
            sz = info["size"]
            fmt = self.endian + info["fmt"]
            if off + sz > len(data):
                continue
            try:
                now_val = struct.unpack(fmt, data[off:off+sz])[0]
            except Exception:
                continue
            old_val = item["val"]
            ok = False
            if mode == "more" and now_val > old_val:
                ok = True
            elif mode == "less" and now_val < old_val:
                ok = True
            elif mode == "same" and now_val == old_val:
                ok = True
            if ok:
                new_cand.append({"offset": off, "type": typ, "val": now_val})
        self.scan_candidates = new_cand
        self.last_search_list = [{"offset": x["offset"], "type": x["type"], "note": ""} for x in new_cand]
        self.info_label.text = f"筛选后候选：{len(self.scan_candidates)}"

    def scan_timestamp(self, instance):
        data = self.decrypted_data
        hits = []
        fmt32 = self.endian + "I"
        sz32 = 4
        fmt64 = self.endian + "Q"
        sz64 = 8
        for i in range(len(data) - sz32 + 1):
            try:
                v = struct.unpack(fmt32, data[i:i+sz32])[0]
                if 946656000 < v < 4102444800:
                    hits.append({"offset": i, "type": "u32", "note": "sec"})
            except Exception:
                pass
        for i in range(len(data) - sz64 + 1):
            try:
                v = struct.unpack(fmt64, data[i:i+sz64])[0]
                if 946656000000 < v < 4102444800000:
                    hits.append({"offset": i, "type": "u64", "note": "ms"})
            except Exception:
                pass
        self.last_search_list = hits
        preview = ",".join(f'{h["offset"]}({h["note"]})' for h in hits[:8])
        self.info_label.text = f"可疑时间戳位置：{preview}" if hits else "未找到时间戳"

    def set_ts_now(self, instance):
        if not self.last_search_list:
            self.info_label.text = "先扫描时间戳"
            return
        data = bytearray(self.decrypted_data)
        now_sec = int(time.time())
        now_ms = int(time.time() * 1000)
        for entry in self.last_search_list:
            off = entry["offset"]
            typ = entry["type"]
            note = entry["note"]
            info = TYPE_INFO.get(typ)
            if info is None:
                continue
            sz = info["size"]
            fmt = self.endian + info["fmt"]
            if off + sz > len(data):
                continue
            val = now_ms if note == "ms" else now_sec
            try:
                data[off:off+sz] = struct.pack(fmt, val)
            except Exception:
                continue
        self.decrypted_data = bytes(data)
        self.save_back_to_file()
        self.info_label.text = "✅ 时间戳更新为当前时间"

    def scan_protobuf(self, instance):
        data = self.decrypted_data
        out = []
        pos = 0
        n = len(data)
        while pos < n:
            b = data[pos]
            wire = b & 7
            tag = b >> 3
            if wire in (0, 1, 2, 5):
                out.append(f"pos:{pos} tag:{tag} wire:{wire}")
            if wire == 0:
                pos += 1
                while pos < n and (data[pos] & 0x80):
                    pos += 1
                pos += 1
            elif wire == 1:
                pos += 8
            elif wire == 2:
                pos += 1
                length = 0
                shift = 0
                while pos < n and (data[pos] & 0x80):
                    length |= (data[pos] & 0x7F) << shift
                    shift += 7
                    pos += 1
                if pos < n:
                    length |= (data[pos] & 0x7F) << shift
                    pos += 1
                pos += length
            elif wire == 5:
                pos += 4
            else:
                pos += 1
        self.text_area.text = "\n".join(out[:80])
        self.info_label.text = f"简易PB扫描，共识别 {len(out)} 个疑似字段"

    def write_offset_by_type(self, typ):
        if not self.file_path:
            self.info_label.text = "先加载 save 文件"
            return
        try:
            offset = self.parse_offset(self.offset_input.text)
            raw_val = self.val_input.text.strip()
            if typ in ("float", "double"):
                new_val = float(raw_val)
            else:
                new_val = int(raw_val)
        except Exception:
            self.info_label.text = "偏移或数值格式错误"
            return
        info = TYPE_INFO[typ]
        fmt = self.endian + info["fmt"]
        sz = info["size"]
        data = bytearray(self.decrypted_data)
        if offset + sz > len(data):
            self.info_label.text = "偏移超出范围"
            return
        try:
            data[offset:offset+sz] = struct.pack(fmt, new_val)
        except Exception as e:
            self.info_label.text = f"打包失败：{e}"
            return
        self.decrypted_data = bytes(data)
        self.save_back_to_file()
        self.info_label.text = f"✅ 偏移 {offset} {typ} 写入完成"

    def batch_write_list(self, instance):
        if not self.last_search_list:
            self.info_label.text = "没有搜索结果，无法批量修改"
            return
        try:
            raw_val = self.val_input.text.strip()
            first_type = self.last_search_list[0]["type"]
            if first_type in ("float", "double"):
                new_val = float(raw_val)
            else:
                new_val = int(raw_val)
        except Exception:
            self.info_label.text = "新数值格式错误"
            return
        data = bytearray(self.decrypted_data)
        for entry in self.last_search_list:
            off = entry["offset"]
            typ = entry["type"]
            info = TYPE_INFO.get(typ)
            if info is None:
                continue
            sz = info["size"]
            fmt = self.endian + info["fmt"]
            if off + sz <= len(data):
                try:
                    data[off:off+sz] = struct.pack(fmt, new_val)
                except Exception:
                    pass
        self.decrypted_data = bytes(data)
        self.save_back_to_file()
        self.info_label.text = f"✅ 批量修改 {len(self.last_search_list)} 处"

    def save_back_to_file(self):
        save_data = self.decrypted_data
        if self.xor_key is not None:
            save_data = bytes(b ^ self.xor_key for b in save_data)
        with open(self.file_path, "wb") as f:
            f.write(save_data)

    def save_offset_config(self, instance):
        if not self.last_search_list:
            self.info_label.text = "没有偏移列表可保存"
            return
        cfg = {
            "endian": self.endian,
            "entries": self.last_search_list,
            "default_value": self.val_input.text.strip()
        }
        try:
            with open("offset_config.json", "w", encoding="utf-8") as f:
                json.dump(cfg, f, indent=2)
            self.info_label.text = "✅ 配置保存 offset_config.json"
        except Exception as e:
            self.info_label.text = f"保存失败：{e}"

    def load_offset_config(self, instance):
        if not os.path.exists("offset_config.json"):
            self.info_label.text = "找不到 offset_config.json"
            return
        try:
            with open("offset_config.json", "r", encoding="utf-8") as f:
                cfg = json.load(f)
            self.endian = cfg.get("endian", "<")
            self.last_search_list = cfg.get("entries", [])
            self.val_input.text = cfg.get("default_value", "")
            self.info_label.text = f"✅ 加载配置，共 {len(self.last_search_list)} 个偏移"
        except Exception as e:
            self.info_label.text = f"配置读取失败：{e}"

    def export_decrypted(self, instance):
        if not self.file_path:
            self.info_label.text = "先加载 save 文件"
            return
        outname = self.file_path + ".decrypted"
        try:
            with open(outname, "wb") as f:
                f.write(self.decrypted_data)
            self.info_label.text = f"✅ 导出解密：{outname}"
        except Exception as e:
            self.info_label.text = f"导出失败：{e}"

    def check_crc(self, instance):
        crc = zlib.crc32(self.decrypted_data) & 0xffffffff
        self.info_label.text = f"当前数据 CRC32：{crc:08X}"

    def show_hex(self, instance):
        preview = self.decrypted_data[:256]
        out = ""
        for i, b in enumerate(preview):
            if i % 16 == 0:
                out += f"\n{i:04X}: "
            out += f"{b:02X} "
        self.text_area.text = out
        self.info_label.text = "十六进制预览（前256字节）"

    def save_modify(self, instance):
        if not self.file_path:
            self.info_label.text = "先加载 save 文件"
            return
        if self.file_type in ("JSON", "XML/文本", "PlainText"):
            new_text = self.text_area.text
            try:
                new_data = new_text.encode("utf-8")
                if self.xor_key is not None:
                    new_data = bytes(b ^ self.xor_key for b in new_data)
                with open(self.file_path, "wb") as f:
                    f.write(new_data)
                self.info_label.text = "✅ 文本保存成功"
            except Exception as e:
                self.info_label.text = f"文本保存失败：{e}"
        else:
            self.info_label.text = "二进制 save 请使用偏移写入"

class SaveEditorApp(App):
    def build(self):
        return MainLayout()

if __name__ == "__main__":
    SaveEditorApp().run()
