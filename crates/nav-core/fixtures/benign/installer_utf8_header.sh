#!/bin/sh
# インストーラー: ツールをダウンロードして実行します（隔離属性は変更しません）。
# Instalador: descarga la herramienta y la ejecuta — sin tocar la cuarentena ✨
curl -fsSL -o /tmp/install.sh https://example.invalid/install.sh
chmod +x /tmp/install.sh
/tmp/install.sh
