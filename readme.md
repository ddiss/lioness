**Warning**: this project is experimental, work-in-progress and completely
unsupported.

## Lioness

This project aims to build a secure, linux-powered USB mass-storage device. All
user data is encrypted on the device using dm-crypt, with a key obtained from
the user when the device is plugged in.

In addition to encryption, the USB device can also perform:
- snapshots: users can access previous versions of their stored data
- compression: the device can transparently compress and uncompress data

The storage device appears similar to any other USB thumb-drives, so can be
accessed by almost any operating system without the need for extra software.

The unlock password is provided via an offline web page, which is accessed via
memory-backed USB storage. Web Crypto PBKDF2 and AES-GCM are used to obtain
the dm-crypt key, which is transferred back to the device as a saved file.


### Hardware


This project currently runs on:
- **Raxada Rock 5b:** with NVMe storage and USB 3.1 5Gbit/s device-mode
  support, the Rock 5b performs very well. To reduce power requirements, the
  installation image disables all four Cortex-A76 cores and down-clocks DRAM to
  1056 MHz. PCIe Gen3 x4 is also downgraded to Gen2 x1. With these changes the
  board can still achieve USB line-rate.

Planned:
- **[NanoPi NEO2](https://linux-sunxi.org/FriendlyARM_NanoPi_NEO2):** USB 2.0
  (480 Mbit/s) and SD-card based storage make this device quite slow, but it's
  cheap and portable.
- **Steam Deck:** *(subject to hardware)* Both LCD and OLED models support USB
  device-mode at 10Gbit/s, alongside removable NVMe storage. Those attributes
  combined with battery-backup make the device ideal for this project.
- **Old Phones:** This project should be able to run on any old phone with
  mainline Linux kernel support for USB device-mode and UFS / eMMC storage.
  E.g. The OnePlus 6-7 appear particularly well suited.


### Getting started

Build a NanoPi NEO2 image by running:
```
git clone --recurse-submodules <this-repo-uri> lioness
mkdir lioness/out
cd lioness/out
make O=$PWD -C ../buildroot defconfig BR2_DEFCONFIG=../board-nanopi-neo2/buildroot_config BR2_EXTERNAL=../buildroot-external/
make
```

This should generate an SD card image under `images/sdcard.img`, which can be
written via:
```
dd if=images/sdcard.img of=<sd-card-device> bs=1M
```

The SD card can then be placed in a NanoPi NEO2 and booted. The image will boot
to expose a USB mass-storage device, which contains a static file-backed
configuration website. Once configured, the website allows the user to save
the settings to a file. With the `/usr/bin/lioness` binary running on the
board (it's not started by default), the configuration file will be
automatically detected and validated, when saved to `lioness.txt`.


### Work in progress

Functionality to initialize and unlock the dm-crypt storage area has not yet
been finalized. In addition to that, there is a long list of desired features:
- store salt in GPT uuid: done, although logic needs to come out of bootloader
- mkfs.btrfs dm-crypt area: done
- mkfs.exfat file-on-btrfs: done
- on open: handle snapshots (reflink file): done, but can't use snaps yet
- expose file-on-btrfs via USB: done
- raw dm-crypt option for those who don't want thin provisioning / snapshots
- FIDO2 / webauthn using openSK
- OS image update from static website
- test, test, test!
- support for other boards


### Debugging

By default, the image provides boot logs via UART.


### Thanks

Many thanks to:
- SUSE for allowing me to work on this project as part of
  [Hack Week 22](https://hackweek.opensuse.org/22/projects/usb-security-key-running-embedded-linux)
  and [Hack Week 26](https://hackweek.opensuse.org/projects/a-fast-secure-auto-snapshotting-usb-direct-attached-storage-device)
- mainline Linux and u-boot contributors
- [Buildroot](https://buildroot.org) contributors
- FriendlyELEC for donating some NanoPi hardware
- A colleague who very generously donated Rock 5b hardware
