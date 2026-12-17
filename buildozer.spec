[app]
package.name = slgsaveeditor
package.domain = org.slgsaveeditor
source.dir = .
source.include_exts = py,png,jpg,kv,atlas
version = 0.1

requirements = python3,kivy==2.3.0

android.api = 33
android.ndk = 25b
android.sdk = 24
android.enable_androidx = True
android.allow_backup = True
android.private_storage = True

android.permissions = READ_MEDIA_IMAGES, READ_MEDIA_VIDEO, READ_MEDIA_AUDIO

orientation = portrait
title = SLG Save 修改器
package.icon =
