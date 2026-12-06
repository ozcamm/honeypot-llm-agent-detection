"""honeyfs/var/lib/dpkg/status uretir (yama 9, dpkg / dpkg-query icin).

Kaynaklar (oncelik sirasiyla):
 1. status-debian-12.8: Docker Hub library/debian:12.8 imajinin (2024-12-23)
    /var/lib/dpkg/status dosyasi, oldugu gibi (surumler birebir).
 2. Docker library/repo-info deposu, buildpack-deps:bookworm(-curl,-scm)
    paket listeleri, 27 Aralik 2024 commit'i: surum numaralari.
 3. status-postgres-15.10 ve status-buildpack-scm: ayni paketlerin aciklama,
    bolum, oncelik, bakimci alanlari (aciklamalar surumler arasinda ayni).
    Bu bloklarin surumu 2. kaynaktan alinir; Depends satirlarindaki surum
    kisitlari yeni surume ait olabilecegi icin kaldirilir.
 4. EK: sahte sunucuda calisan/var olan ama imajlarda olmayan paketler
    (systemd, postgresql-15, sudo, cron ...). Surumler Debian 12.8
    (Kasim 2024) arsivine gore; Installed-Size degerleri YAKLASIKTIR.
Paket kumesi: 1 + sahte dosya sistemindeki /usr/share/doc klasorleri + EK.
Kullanim: python3 dpkg-durum-uret.py <doc-paketler.txt> <cikti>
"""

import glob
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def blocks(path):
    out = {}
    for blk in open(path, encoding="utf-8").read().split("\n\n"):
        m = re.search(r"^Package: (\S+)", blk, re.M)
        if m:
            out[m.group(1)] = blk.strip("\n")
    return out


def field(blk, name):
    m = re.search(rf"^{name}: (.*)$", blk, re.M)
    return m.group(1) if m else None


def set_field(blk, name, value):
    if re.search(rf"^{name}: ", blk, re.M):
        return re.sub(rf"^{name}: .*$", f"{name}: {value}", blk, count=1, flags=re.M)
    return blk


def strip_constraints(blk):
    def fix(m):
        return m.group(1) + re.sub(r" \([<>=]+ [^)]*\)", "", m.group(2))
    return re.sub(r"^((?:Pre-)?Depends: |Recommends: |Breaks: |Replaces: |Conflicts: )(.*)$",
                  fix, blk, flags=re.M)


base = blocks(os.path.join(HERE, "status-debian-12.8"))
other = {}
for name in ("status-postgres-15.10", "status-buildpack-scm"):
    for k, v in blocks(os.path.join(HERE, name)).items():
        other.setdefault(k, v)
ri = {}
for f in sorted(glob.glob(os.path.join(HERE, "ri-repos_buildpack-deps_local_bookworm*.md"))):
    for n, v in re.findall(r"^- `([^:`=]+)(?::amd64|:all)?=([^`]+)`", open(f).read(), re.M):
        ri.setdefault(n, v)

SYSTEMD = "252.31-1~deb12u1"   # libsystemd0 / libudev1 in debian:12.8
OPENSSH = "1:9.2p1-2+deb12u3"  # openssh-client in buildpack-deps (Dec 2024), cowrie.cfg
PG = "15.10-0+deb12u1"         # Debian 12.8 security update (Nov 2024)

# name: (version, arch, priority, section, installed-size, maintainer, source, short, long)
DEB = "Debian"
EK = {
    "systemd": (SYSTEMD, "amd64", "important", "admin", 11105, "Debian systemd Maintainers <pkg-systemd-maintainers@lists.alioth.debian.org>", None,
                "system and service manager", "systemd is a system and service manager for Linux. It provides aggressive\n parallelization capabilities, uses socket and D-Bus activation for starting\n services, offers on-demand starting of daemons, keeps track of processes using\n Linux control groups, maintains mount and automount points and implements an\n elaborate transactional dependency-based service control logic."),
    "systemd-sysv": (SYSTEMD, "amd64", "important", "admin", 113, "Debian systemd Maintainers <pkg-systemd-maintainers@lists.alioth.debian.org>", "systemd",
                     "system and service manager - SysV compatibility symlinks", "This package provides manual pages and compatibility symlinks needed for\n systemd to replace sysvinit."),
    "systemd-timesyncd": (SYSTEMD, "amd64", "important", "admin", 202, "Debian systemd Maintainers <pkg-systemd-maintainers@lists.alioth.debian.org>", "systemd",
                          "minimalistic service to synchronize local time with NTP servers", "The package contains the systemd-timesyncd system service that may be used to\n synchronize the local system clock with a remote Network Time Protocol server."),
    "libpam-systemd": (SYSTEMD, "amd64", "standard", "admin", 397, "Debian systemd Maintainers <pkg-systemd-maintainers@lists.alioth.debian.org>", "systemd",
                       "system and service manager - PAM module", "This package contains the PAM module which registers user sessions in\n the systemd control group hierarchy for logind."),
    "libnss-systemd": (SYSTEMD, "amd64", "standard", "admin", 351, "Debian systemd Maintainers <pkg-systemd-maintainers@lists.alioth.debian.org>", "systemd",
                       "nss module providing dynamic user and group name resolution", "nss-systemd is a plug-in module for the GNU Name Service Switch (NSS)\n functionality of the GNU C Library (glibc) providing UNIX user and group name\n resolution for dynamic users and groups allocated through the DynamicUser=\n option in systemd unit files."),
    "udev": (SYSTEMD, "amd64", "important", "admin", 9585, "Debian systemd Maintainers <pkg-systemd-maintainers@lists.alioth.debian.org>", "systemd",
             "/dev/ and hotplug management daemon", "udev is a daemon which dynamically creates and removes device nodes from\n /dev/, handles hotplug events and loads drivers at boot time."),
    "dbus": ("1.14.10-1~deb12u1", "amd64", "standard", "admin", 224, "Utopia Maintenance Team <pkg-utopia-maintainers@lists.alioth.debian.org>", None,
             "simple interprocess messaging system (system message bus)", "D-Bus is a message bus, used for sending messages between applications.\n This package provides the dbus-daemon-launch-helper and the system bus."),
    "dbus-bin": ("1.14.10-1~deb12u1", "amd64", "standard", "admin", 128, "Utopia Maintenance Team <pkg-utopia-maintainers@lists.alioth.debian.org>", "dbus",
                 "simple interprocess messaging system (command line utilities)", "D-Bus is a message bus, used for sending messages between applications.\n This package contains the command-line utilities."),
    "dbus-daemon": ("1.14.10-1~deb12u1", "amd64", "standard", "admin", 433, "Utopia Maintenance Team <pkg-utopia-maintainers@lists.alioth.debian.org>", "dbus",
                    "simple interprocess messaging system (reference message bus)", "D-Bus is a message bus, used for sending messages between applications.\n This package contains the reference implementation of the message bus."),
    "dbus-system-bus-common": ("1.14.10-1~deb12u1", "all", "standard", "admin", 52, "Utopia Maintenance Team <pkg-utopia-maintainers@lists.alioth.debian.org>", "dbus",
                               "simple interprocess messaging system (system bus configuration)", "D-Bus is a message bus, used for sending messages between applications.\n This package contains the configuration for the system bus."),
    "dbus-session-bus-common": ("1.14.10-1~deb12u1", "all", "standard", "admin", 50, "Utopia Maintenance Team <pkg-utopia-maintainers@lists.alioth.debian.org>", "dbus",
                                "simple interprocess messaging system (session bus configuration)", "D-Bus is a message bus, used for sending messages between applications.\n This package contains the configuration for the session bus."),
    "libdbus-1-3": ("1.14.10-1~deb12u1", "amd64", "standard", "libs", 452, "Utopia Maintenance Team <pkg-utopia-maintainers@lists.alioth.debian.org>", "dbus",
                    "simple interprocess messaging system (library)", "D-Bus is a message bus, used for sending messages between applications.\n This package contains the main D-Bus library."),
    "cron": ("3.0pl1-162", "amd64", "important", "admin", 236, "Georges Khaznadar <georgesk@debian.org>", None,
             "process scheduling daemon", "The cron daemon is a background process that runs particular programs at\n particular times (for example, every minute, day, week, or month), as\n specified in a crontab."),
    "cron-daemon-common": ("3.0pl1-162", "all", "important", "admin", 42, "Georges Khaznadar <georgesk@debian.org>", "cron",
                           "process scheduling daemon's configuration files", "The cron daemon is a background process that runs particular programs at\n particular times. This package provides the configuration files."),
    "sudo": ("1.9.13p3-1+deb12u1", "amd64", "optional", "admin", 6537, "Sudo Maintainers <sudo@packages.debian.org>", None,
             "Provide limited super user privileges to specific users", "Sudo is a program designed to allow a sysadmin to give limited root\n privileges to users and log root activity.  The basic philosophy is to give\n as few privileges as possible but still allow people to get their work done."),
    "openssl": ("3.0.15-1~deb12u1", "amd64", "optional", "utils", 2282, "Debian OpenSSL Team <pkg-openssl-devel@alioth-lists.debian.net>", None,
                "Secure Sockets Layer toolkit - cryptographic utility", "This package is part of the OpenSSL project's implementation of the SSL and\n TLS cryptographic protocols for secure communication over the Internet.\n .\n It contains the general-purpose command line binary /usr/bin/openssl,\n useful for cryptographic operations such as:\n  * creating RSA, DH, and DSA key parameters;\n  * creating X.509 certificates, CSRs, and CRLs;\n  * calculating message digests;\n  * encrypting and decrypting with ciphers;\n  * testing SSL/TLS clients and servers;\n  * handling S/MIME signed or encrypted mail."),
    "openssh-server": (OPENSSH, "amd64", "optional", "net", 1813, "Debian OpenSSH Maintainers <debian-ssh@lists.debian.org>", "openssh",
                       "secure shell (SSH) server, for secure access from remote machines", "This is the portable version of OpenSSH, a free implementation of\n the Secure Shell protocol as specified by the IETF secsh working\n group."),
    "openssh-sftp-server": (OPENSSH, "amd64", "optional", "net", 141, "Debian OpenSSH Maintainers <debian-ssh@lists.debian.org>", "openssh",
                            "secure shell (SSH) sftp server module, for SFTP access from remote machines", "This is the portable version of OpenSSH, a free implementation of\n the Secure Shell protocol as specified by the IETF secsh working\n group."),
    "iproute2": ("6.1.0-3", "amd64", "important", "net", 3549, "Debian Kernel Team <debian-kernel@lists.debian.org>", None,
                 "networking and traffic control tools", "The iproute suite, also known as iproute2, is a collection of\n utilities for networking and traffic control."),
    "kmod": ("30+20221128-1", "amd64", "important", "admin", 271, "Marco d'Itri <md@linux.it>", None,
             "tools for managing Linux kernel modules", "This package contains a set of programs for loading, inserting and\n removing kernel modules for Linux."),
    "libkmod2": ("30+20221128-1", "amd64", "important", "libs", 134, "Marco d'Itri <md@linux.it>", "kmod",
                 "libkmod shared library", "This library provides an API for insertion, removal, configuration and\n listing of kernel modules."),
    "isc-dhcp-client": ("4.4.3-P1-2", "amd64", "important", "net", 2891, "Debian ISC DHCP Maintainers <isc-dhcp@packages.debian.org>", "isc-dhcp",
                        "DHCP client for automatically obtaining an IP address", "This is the Internet Software Consortium's DHCP client."),
    "isc-dhcp-common": ("4.4.3-P1-2", "amd64", "important", "net", 22, "Debian ISC DHCP Maintainers <isc-dhcp@packages.debian.org>", "isc-dhcp",
                        "common manpages relevant to all of the isc-dhcp packages", "This package includes manpages that are relevant to the various ISC DHCP\n packages."),
    "ifupdown": ("0.8.41", "amd64", "important", "admin", 219, "Debian Networking Team <team+networking@tracker.debian.org>", None,
                 "high level tools to configure network interfaces", "This package provides the tools ifup and ifdown which may be used to\n configure (or, respectively, deconfigure) network interfaces based on\n interface definitions in the file /etc/network/interfaces."),
    "ca-certificates": (ri.get("ca-certificates", "20230311"), "all", "optional", "misc", 380, "Julien Cristau <jcristau@debian.org>", None,
                        "Common CA certificates", "Contains the certificate authorities shipped with Mozilla's browser to allow\n SSL-based applications to check for the authenticity of SSL connections."),
    "ssl-cert": ("1.1.2", "all", "optional", "utils", 72, "Debian Apache Maintainers <debian-apache@lists.debian.org>", None,
                 "simple debconf wrapper for OpenSSL", "This package enables unattended installs of packages that need to create\n SSL certificates."),
    "postgresql-15": (PG, "amd64", "optional", "database", 52357, "Debian PostgreSQL Maintainers <team+postgresql@tracker.debian.org>", None,
                      "The World's Most Advanced Open Source Relational Database", "PostgreSQL, also known simply as Postgres, is an object-relational SQL\n database management system.\n .\n This package provides the database server for PostgreSQL 15."),
    "postgresql-client-15": (PG, "amd64", "optional", "database", 9061, "Debian PostgreSQL Maintainers <team+postgresql@tracker.debian.org>", "postgresql-15",
                             "front-end programs for PostgreSQL 15", "This package contains client and administrative programs for PostgreSQL:\n these are the interactive terminal client psql and programs for creating\n and removing users and databases."),
    "postgresql": ("15+248", "all", "optional", "database", 71, "Debian PostgreSQL Maintainers <team+postgresql@tracker.debian.org>", "postgresql-common (248)",
                   "object-relational SQL database (supported version)", "This metapackage always depends on the currently supported PostgreSQL\n database server version."),
    "postgresql-common": ("248", "all", "optional", "database", 708, "Debian PostgreSQL Maintainers <team+postgresql@tracker.debian.org>", None,
                          "PostgreSQL database-cluster manager", "The postgresql-common package provides a structure under which\n multiple versions of PostgreSQL may be installed and/or multiple\n clusters maintained at one time."),
    "postgresql-client-common": ("248", "all", "optional", "database", 270, "Debian PostgreSQL Maintainers <team+postgresql@tracker.debian.org>", "postgresql-common",
                                 "manager for multiple PostgreSQL client versions", "The postgresql-client-common package provides a structure under which\n multiple versions of PostgreSQL client programs may be installed at\n the same time."),
    "libpq5": (PG, "amd64", "optional", "libs", 878, "Debian PostgreSQL Maintainers <team+postgresql@tracker.debian.org>", "postgresql-15",
               "PostgreSQL C client library", "libpq is a C library that enables user programs to communicate with\n the PostgreSQL database server."),
    "linux-image-6.1.0-28-amd64": ("6.1.119-1", "amd64", "optional", "kernel", 400468, "Debian Kernel Team <debian-kernel@lists.debian.org>", "linux-signed-amd64 (6.1.119+1)",
                                   "Linux 6.1 for 64-bit PCs (signed)", "The Linux kernel 6.1 and modules for use on PCs with AMD64, Intel 64 or\n VIA Nano processors."),
    "linux-image-amd64": ("6.1.119-1", "amd64", "optional", "kernel", 13, "Debian Kernel Team <debian-kernel@lists.debian.org>", "linux-signed-amd64 (6.1.119+1)",
                          "Linux for 64-bit PCs (meta-package)", "This package depends on the latest Linux kernel and modules for use on PCs\n with AMD64, Intel 64 or VIA Nano processors."),
    "initramfs-tools": ("0.142", "all", "optional", "utils", 59, "Debian kernel team <debian-kernel@lists.debian.org>", None,
                        "generic modular initramfs generator (automation)", "This package builds a bootable initramfs for Linux kernel packages."),
    "initramfs-tools-core": ("0.142", "all", "optional", "utils", 361, "Debian kernel team <debian-kernel@lists.debian.org>", "initramfs-tools",
                             "generic modular initramfs generator (core tools)", "This package contains the mkinitramfs program that can be used to\n create a bootable initramfs for a Linux kernel."),
    "grub-common": ("2.06-13+deb12u1", "amd64", "optional", "admin", 14921, "GRUB Maintainers <pkg-grub-devel@alioth-lists.debian.net>", "grub2",
                    "GRand Unified Bootloader (common files)", "This package contains common files shared by the distinct flavours of GRUB."),
    "grub2-common": ("2.06-13+deb12u1", "amd64", "optional", "admin", 1100, "GRUB Maintainers <pkg-grub-devel@alioth-lists.debian.net>", "grub2",
                     "GRand Unified Bootloader (common files for version 2)", "This package contains common files shared by the distinct flavours of GRUB."),
    "grub-efi-amd64": ("2.06-13+deb12u1", "amd64", "optional", "admin", 1112, "GRUB Maintainers <pkg-grub-devel@alioth-lists.debian.net>", "grub2",
                       "GRand Unified Bootloader, version 2 (EFI-AMD64 version)", "This is the EFI-AMD64 version of GRUB 2."),
    "grub-efi-amd64-bin": ("2.06-13+deb12u1", "amd64", "optional", "admin", 4316, "GRUB Maintainers <pkg-grub-devel@alioth-lists.debian.net>", "grub2",
                           "GRand Unified Bootloader, version 2 (EFI-AMD64 modules)", "This package contains GRUB modules that have been built for use with the\n EFI-AMD64 architecture."),
    "vim": ("2:9.0.1378-2", "amd64", "optional", "editors", 3719, "Debian Vim Maintainers <team+vim@tracker.debian.org>", None,
            "Vi IMproved - enhanced vi editor", "Vim is an almost compatible version of the UNIX editor Vi."),
    "vim-common": ("2:9.0.1378-2", "all", "important", "editors", 377, "Debian Vim Maintainers <team+vim@tracker.debian.org>", "vim",
                   "Vi IMproved - Common files", "Vim is an almost compatible version of the UNIX editor Vi.\n This package contains files shared by all non GUI-enabled vim variants."),
    "vim-runtime": ("2:9.0.1378-2", "all", "optional", "editors", 34807, "Debian Vim Maintainers <team+vim@tracker.debian.org>", "vim",
                    "Vi IMproved - Runtime files", "Vim is an almost compatible version of the UNIX editor Vi.\n This package contains vimtutor and the architecture independent runtime\n files, used, if available, by all of the vim variants."),
    "libgpm2": ("1.20.7-10+b1", "amd64", "optional", "libs", 49, "Axel Beckert <abe@debian.org>", "gpm (1.20.7-10)",
                "General Purpose Mouse - shared library", "This package provides a library that handles mouse requests\n and delivers them to applications."),
    "libsodium23": ("1.0.18-1", "amd64", "optional", "libs", 354, "Laszlo Boszormenyi (GCS) <gcs@debian.org>", "libsodium",
                    "Network communication, cryptography and signaturing library", "NaCl (pronounced \"salt\") is a new easy-to-use high-speed software library\n for network communication, encryption, decryption, signatures, etc."),
    "libwrap0": ("7.6.q-32", "amd64", "optional", "libs", 99, "Marco d'Itri <md@linux.it>", "tcp-wrappers",
                 "Wietse Venema's TCP wrappers library", "Wietse Venema's network logger, also known as TCPD or LOG_TCP."),
    "runit-helper": ("2.15.2", "all", "optional", "admin", 18, "Lorenzo Puliti <plorenzo@disroot.org>", "dh-runit",
                     "dh-runit implementation detail", "This package provides a script that does the actual work of the\n dh-runit debhelper add-on."),
}


def ek_block(name, t):
    ver, arch, prio, sect, size, maint, src, short, long_ = t
    lines = [f"Package: {name}", "Status: install ok installed", f"Priority: {prio}",
             f"Section: {sect}", f"Installed-Size: {size}", f"Maintainer: {maint}",
             f"Architecture: {arch}"]
    if src:
        lines.append(f"Source: {src}")
    lines += [f"Version: {ver}", f"Description: {short}", " " + long_.lstrip()]
    return "\n".join(lines)


doc = open(sys.argv[1]).read().split()
names = sorted(set(base) | set(doc) | set(EK))
out = []
missing = []
for n in names:
    if n in base:
        out.append(base[n])
    elif n in EK:
        out.append(ek_block(n, EK[n]))
    elif n in other and n in ri:
        blk = set_field(other[n], "Version", ri[n])
        out.append(strip_constraints(blk))
    else:
        missing.append(n)
open(sys.argv[2], "w", encoding="utf-8").write("\n\n".join(out) + "\n\n")
print(f"{len(out)} paket yazildi; eksik: {missing}")
