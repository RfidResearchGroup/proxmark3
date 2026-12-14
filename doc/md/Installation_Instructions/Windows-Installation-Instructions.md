<a id="top"></a>

# Windows Installation instructions


## Table of Contents
- [Windows Installation instructions](#windows-installation-instructions)
  - [Table of Contents](#table-of-contents)
  - [Installing on WSL 2](#installing-on-wsl-2)
  - [Installing dev-environment with ProxSpace2](#installing-dev-environment-with-proxspace2)
  - [Install ProxSpace2](#install-proxspace2)
  - [Launch ProxSpace2](#launch-proxspace2)
  - [Clone the Iceman repository](#clone-the-iceman-repository)
  - [Compile and use the project](#compile-and-use-the-project)
  - [Update ProxSpace2](#update-proxspace2)
  - [Done!](#done)
- [Installing pre-compiled binaries](#installing-pre-compiled-binaries)
- [Installing dev-environment with WSL 1](#installing-dev-environment-with-wsl-1)
    - [More about WSL 1](#more-about-wsl-1)
  - [X Server Installation](#x-server-installation)
  - [Windows Terminal Installation](#windows-terminal-installation)
  - [Dependencies](#dependencies)
  - [Clone the Iceman repository](#clone-the-iceman-repository-1)
  - [Compile and use the project](#compile-and-use-the-project-1)
  - [Done!](#done-1)




There are three ways to install, build and use Proxmark3 on Windows:

* Using **ProxSpace2**, a ready-to-use MSYS2 environment with everything needed to build the client and firmware. It replaces Gator96100's ProxSpace, which is archived.
* Using native **WSL 1**, if you're running a Windows 10 version recent enough (FCU 1709 or later)
* Using native **WSL 2**, if you're running Windows 11 (Build 22000 or later), and has its [own readme](Windows-WSL2-Installation-Instructions.md).

We have listed three ways to use these two setups  (dev environment vs pre-compiled binaries)

---
## Installing on WSL 2
^[Top](#top)
Installing on WSL 2 use this [installation readme](Windows-WSL2-Installation-Instructions.md).

## Installing dev-environment with ProxSpace2
^[Top](#top)

[ProxSpace2](https://github.com/Antiklesys/ProxSpace2) is a self-contained folder: no admin rights are needed and nothing is installed system-wide. It needs 64-bit Windows 10 (1809 or later) or Windows 11. Each release is tested by building and testing this repository.

## Install ProxSpace2
^[Top](#top)

In PowerShell:

```powershell
irm https://github.com/Antiklesys/ProxSpace2/releases/latest/download/install.ps1 | iex
```

This installs ProxSpace2 to `C:\ProxSpace2` and adds a Start menu shortcut and a Windows Terminal profile. To choose another folder, or to also clone this repository:

```powershell
& ([scriptblock]::Create((irm https://github.com/Antiklesys/ProxSpace2/releases/latest/download/install.ps1))) -Path D:\ProxSpace2 -Clone
```

Choose a path without spaces.

Good example
```
D:\ProxSpace2
```

Bad example
```
C:\My Documents\ProxSpace2
     ^
```

If you're running Windows in a VirtualBox guest, don't install ProxSpace2 on a shared drive.

For more options, see the [ProxSpace2 README](https://github.com/Antiklesys/ProxSpace2).

## Launch ProxSpace2
^[Top](#top)

Open ProxSpace2 from the Start menu or Windows Terminal, or run `ProxSpace2.cmd` in the install folder.

You'll get a Bash prompt in the ProxSpace2 `pm3` sub-directory, which is your home directory.

Please note you will need to use `/` in paths as you are using Bash.

## Clone the Iceman repository
^[Top](#top)

Skip the `git clone` if you installed with `-Clone`.

```sh
cd
git clone https://github.com/RfidResearchGroup/proxmark3.git
cd proxmark3
```

If you're a contributing developer, you probably want to be able to use `make style`. If so, you've got to install astyle. ProxSpace2 ships without package databases, so update the environment first:

```sh
pacman -Syu
pacman -S mingw-w64-ucrt-x86_64-astyle
```

## Compile and use the project
^[Top](#top)

To use the compiled client, the only differences are that executables end with `.exe` (e.g. `proxmark3.exe`) and that the Proxmark3 port is one of your `comX` ports where "X" is the com port number assigned to proxmark3 under Windows, so commands like `proxmark3 /dev/ttyACMX` become `proxmark3.exe comX`.

ProxSpace2 runs `make` in parallel by default (`MAKEFLAGS=-j<cores>`); set `MAKEFLAGS` yourself to override it.

## Update ProxSpace2
^[Top](#top)

Run the install command again. It replaces the environment and keeps the `pm3` workspace with your clones. Close ProxSpace2 first.

## Done!
^[Top](#top)

Now you're ready to follow the [compilation instructions](/doc/md/Use_of_Proxmark/0_Compilation-Instructions.md).


# Installing pre-compiled binaries
^[Top](#top)

There are a community effort by @gator96100 to make up-to-date precompiled version of the official repository and this repository.
[www.proxmarkbuilds.org](https://www.proxmarkbuilds.org/)

It has excellent instructions to follow. 



# Installing dev-environment with WSL 1
^[Top](#top)

WSL 1 requires to run on Windows 10 version 1709 or above. Previous windows versions didn't have support for COM ports.

### More about WSL 1
^[Top](#top)

Install WSL 1 with e.g. the standard Ubuntu 24.04 or later. You can follow the guide on [Microsoft Docs](https://docs.microsoft.com/en-us/windows/wsl/install-win10) but be careful to follow WSL 1 specific instructions! When they recommend you to restart, you must restart.

For WSL 1 configuration, see [Manage and configure Windows Subsystem for Linux](https://docs.microsoft.com/en-us/windows/wsl/wsl-config).

Make sure your WSL 1 can launch Windows processes to get the `pm3` scripts working (cf `interop` in the WSL settings).

## X Server Installation
^[Top](#top)

If you want to run the graphical components of the Proxmark3 client, you need to install a X Server such as in the list below, and launch it, e.g. by executing XLaunch.
 * [VcXsrv](https://sourceforge.net/projects/vcxsrv/) 
 * [Xming](https://sourceforge.net/projects/xming/) 


## Windows Terminal Installation
^[Top](#top)

Microsoft has recently released a new terminal for their OS. It is much better experience than old `cmd.exe` so we strongly recommend installing it.
It is also open sourced (see [github.com/microsoft/terminal](https://github.com/microsoft/terminal)). You can download and install from [GitHub](https://github.com/microsoft/terminal/releases/latest) or [Microsoft Store](https://www.microsoft.com/en-us/p/windows-terminal/9n0dx20hk701).


## Dependencies
^[Top](#top)

Enter WSL prompt (`wsl` or Start Windows Terminal with `wt`) and from there, follow the [Linux Installation Instructions](/doc/md/Installation_Instructions/Linux-Installation-Instructions.md) for Ubuntu, summarized here below:

Make sure your WSL guest OS is up-to-date first:

```sh
sudo apt-get update
sudo apt-get upgrade -y
sudo apt-get auto-remove -y
```

Install dependencies:

```sh
sudo apt-get install --no-install-recommends git ca-certificates build-essential pkg-config \
libreadline-dev gcc-arm-none-eabi libnewlib-dev qt6-base-dev \
libbz2-dev liblz4-dev zlib1g-dev libpython3-dev libssl-dev libgd-dev
```
> [!NOTE]
> * If you don't need the graphical components of the
>   Proxmark3 client, you can skip the installation of `qtbase6-dev`.
> * If you don't need support for Python3 scripts in the
>   Proxmark3 client, you can skip the installation of `libpython3-dev`.
> * If you don't need support for decompressing compressed Google Smart Tap payloads
>   in the Proxmark3 client, you can skip the installation of `zlib1g-dev`.
> * If you don't need support for NFC ePaper devices in the
>   PM3 device, you can skip the installation of `libgd-dev`.

## Clone the Iceman repository
^[Top](#top)

```sh
git clone https://github.com/RfidResearchGroup/proxmark3.git
```

## Compile and use the project
^[Top](#top)

To use the compiled client, the only difference is that the Proxmark3 port is translated from your `comX` port where **"X"** is the com port number assigned to proxmark3 under Windows, to a `/dev/ttySX`, so commands become:

```sh
proxmark3 /dev/ttyACM0  =>  proxmark3 /dev/ttySX
```

Depending on the Windows version, you might need to give permission to the current user to access `/dev/ttySX`: (change **X** to your port number)

```sh
ls -al /dev/ttySX
groups|grep dialout
```

If group ownership is `dialout` and your user is member of `dialout` group, all is fine. Else you'll have to provide access to `/dev/ttySX`: (Unfortunately the access rights of the port won't survive and will have to be fixed again next time.)

```sh
sudo chmod 666 /dev/ttySX
```

If you installed an X Server and compiled the Proxmark3 with Qt6 support, you've to export the `DISPLAY` environment variable:

```sh
export DISPLAY=:0
```

And add it to your Bash (or your preferred shell) profile for the next times:

```sh
echo "export DISPLAY=:0" >> ~/.bashrc
```

Note that it may take a quite long time for a freshly plugged Proxmark3 to be visible on a WSL /dev/ttySX port.

## Done!
^[Top](#top)

Now you're ready to follow the [compilation instructions](/doc/md/Use_of_Proxmark/0_Compilation-Instructions.md).

