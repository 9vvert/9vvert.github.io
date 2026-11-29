---
title: System Misc Note - Vol5
categories: [note, system]
tags: [note, system]
---

### sed

想要输出从 0x7fc0开始的若干行，使用`sed -n '/7fc0/,$p`

```
[woc@nixos]> xxd ./roms/Legend\ of\ Zelda,\ The\ -\ A\ Link\ to\ the\ Past\ \(Europe\).sfc | sed -n '/7fc0/,$p' | head -n 10
00007fc0: 5448 4520 4c45 4745 4e44 204f 4620 5a45  THE LEGEND OF ZE
00007fd0: 4c44 4120 2020 020a 0302 0100 468a b975  LDA   ......F..u
00007fe0: ffff ffff 2c82 ffff 2c82 c980 0080 d882  ....,...,.......
00007ff0: ffff ffff 2c82 2c82 2c82 2c82 0080 d882  ....,.,.,.,.....
00008000: d803 e802 f802 2803 3803 0004 1004 8803  ......(.8.......
00008010: 9003 2004 2a04 3404 3e04 4804 5204 5c04  .. .*.4.>.H.R.\.
00008020: 6604 7004 7a04 8404 8e04 9804 a204 ac04  f.p.z...........
00008030: b604 c004 ca04 d404 de04 e804 f204 fc04  ................
00008040: 0605 9805 0006 3c06 3c06 3c06 3c06 3c06  ......<.<.<.<.<.
00008050: 4206 4c06 5206 5806 5e06 6406 6a06 8806  B.L.R.X.^.d.j...
```

其中`,`用于分割位置，代表从`/7fc0/`到`$`(结尾)，`p`表示print. 也就是输出从0x7fc0出现，到结尾的所有行.

### niri下steam游戏工作模式
niri环境启动有时候会无法显示中文。勾选proton启动可以显示，但是鼠标无法正常工作，可能是座标计算错误. 

启动参数用gamescope:

```
gamescope -f -w 1920 -h 1200 -W 1920 -H 1200 -- %command%
```

然后再选择proton启动即可.


### nixos更新flake

使用下列方式安装的codex:

```nix
{pkgs, inputs, ...}:

{
  home.packages = with pkgs; [
    inputs.codex-cli-nix.packages.${pkgs.stdenv.hostPlatform.system}.default
  ];
}
```

先用 `nix flake update codex-cli-nix`

然后再rebuild.


### nixos中的namespace

homemanager中提供了`config`这一namespace, 所以在homemanager下的module可以使用类似下列的方式：

```nix
{ config, ... }:

{
  home.sessionVariables = {
    MY_CONFIG_DIR = "${config.home.homeDirectory}/.myconfig";
  };
}
```

常见内容：

```
config.home.username	当前用户的用户名
config.home.homeDirectory	用户主目录
config.home.packages	用户安装的软件包
config.home.sessionVariables	用户环境变量配置
config.home.sessionPath     向用户会话的PATH中添加内容
config.home.stateVersion	Home Manager 状态版本
config.xdg.configHome	XDG 配置目录
config.xdg.dataHome	XDG 数据目录
config.xdg.cacheHome	XDG 缓存目录
config.programs	所有已声明的 programs 配置
config.services	用户级服务配置
config.wayland	Wayland 相关配置
config.home.file	Home Manager 管理的用户文件
config.systemd.user	用户级 systemd 配置
```

### nixos中home/system级别的sesssion vars

home级别的session:

```nix
# home级
{pkgs, config, ...} :

{
  home.sessionVariables = {
    JAVA_HOME = "${pkgs.jdk21}";

    # set a mutable directory for npm
    NPM_CONFIG_PREFIX = "${config.home.homeDirectory}/.npm-global";
  };
}

# system级
{pkgs,lib,...}:

{
  environment.sessionVariables = {
    CHROME_BIN = lib.getExe pkgs.google-chrome;
    CHROME_HOME = "${pkgs.google-chrome}";
    CHROME_PATH = "${pkgs.google-chrome}/share/google/chrome/chrome";
  };
}
```

激活脚本分别存放在`~/.nix-profile/etc/profile.d/hm-session-vars.sh`和`/etc/set-environment`(指向`/etc/static/set-environment`)，有时候刚build完会发现变量还没有加载，可以手动激活.

但是home级别的脚本有点特殊，它使用了`__HM_SESS_VARS_SOURCED`变量来避免重复加载(如果当前环境中为1，就会跳过后续变量的载入). 所以在激活前可能需要先将其unset：

```
unset __HM_SESS_VARS_SOURCED
source ~/.nix-profile/etc/profile.d/hm-session-vars.sh
```

`hm-session-vars.sh`的一个example如下：

```nix
if [ -n "${__HM_SESS_VARS_SOURCED-}" ]; then return; fi
export __HM_SESS_VARS_SOURCED=1

export BROWSER="firefox"
export EDITOR="vim"
export ELECTRON_OZONE_PLATFORM_HINT="auto"
export GLFW_IM_MODULE="ibus"
export JAVA_HOME="/nix/store/g6dh2a4nr1yj342pnmw5qq6pwi61d8nq-openjdk-21.0.12.1+1"
export LOCALE_ARCHIVE_2_27="/nix/store/8z7kcq606xak58j99r764asa2djb4hmi-glibc-locales-2.42-103/lib/locale/locale-archive"
export NIXOS_OZONE_WL="1"
export NPM_CONFIG_PREFIX="/home/woc/.npm-global"
export PAGER="less"
export SDL_IM_MODULE="fcitx"
export STARSHIP_CONFIG="/home/woc/.config/starship.toml"
export TERMINAL="ghostty"
export VISUAL="vim"
export XMODIFIERS="@im=fcitx"
export _JAVA_AWT_WM_NONREPARENTING="1"
export PATH="/home/woc/.npm-global/bin${PATH:+:}$PATH"
export QT_PLUGIN_PATH="/nix/store/645f2wa2pf4ni8g0jr4avbm2ii0bmqf5-fcitx5-with-addons-5.1.19/lib/qt-6/plugins${QT_PLUGIN_PATH:+:}$QT_PLUGIN_PATH"
```

### nixos下.desktop文件的存放位置

```
/run/current-system/sw/share/applications/	NixOS 系统级安装的应用
~/.nix-profile/share/applications/	用户 Profile 安装的应用
/etc/profiles/per-user/$USER/share/applications/	用户级 Profile，包括部分 Home Manager 配置
~/.local/state/nix/profiles/profile/share/applications/	新版 Nix 用户 Profile 可能使用的位置
~/.local/share/applications/	用户手动创建或修改的 Desktop Entry
/nix/store/*/share/applications/	.desktop 文件实际存储的位置
~/.local/share/flatpak/exports/share/applications/	用户级 Flatpak 应用
/var/lib/flatpak/exports/share/applications/	系统级 Flatpak 应用
```

应用启动器主要通过`$XDG_DATA_DIRS`和`$XDG_DATA_HOME` 两个变量寻找.


### nixos获得二进制包的路径

```
${pkgs.google-chrome}	包的输出路径
pkgs.google-chrome.outPath	包的输出路径
lib.getExe pkgs.google-chrome	获取主要可执行文件
lib.getExe' pkgs.google-chrome "google-chrome-stable"	获取指定名称的可执行文件
${pkgs.google-chrome}/share/...	获取包内指定资源
```
