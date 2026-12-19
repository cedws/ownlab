/**
 * Cloud disk images to suggest for VMs: official images that run
 * cloud-init, which is how ownlab gives a VM its address, SSH keys, and
 * user-data. URLs point at each project's "latest" build where it has one.
 */
export interface VmImage {
  label: string;
  /** Disk image URL per host architecture (`x86_64`, `aarch64`). */
  urls: Partial<Record<"x86_64" | "aarch64", string>>;
}

const ubuntu = (v: string, code: string): VmImage => ({
  label: `Ubuntu ${v}`,
  urls: {
    x86_64: `https://cloud-images.ubuntu.com/${code}/current/${code}-server-cloudimg-amd64.img`,
    aarch64: `https://cloud-images.ubuntu.com/${code}/current/${code}-server-cloudimg-arm64.img`,
  },
});

const debian = (v: string, code: string): VmImage => ({
  label: `Debian ${v}`,
  urls: {
    x86_64: `https://cloud.debian.org/images/cloud/${code}/latest/debian-${v}-genericcloud-amd64.qcow2`,
    aarch64: `https://cloud.debian.org/images/cloud/${code}/latest/debian-${v}-genericcloud-arm64.qcow2`,
  },
});

const perArch = (label: string, url: (arch: string) => string): VmImage => ({
  label,
  urls: { x86_64: url("x86_64"), aarch64: url("aarch64") },
});

export const VM_IMAGES: VmImage[] = [
  ubuntu("26.04 LTS", "resolute"),
  ubuntu("24.04 LTS", "noble"),
  ubuntu("22.04 LTS", "jammy"),
  debian("13", "trixie"),
  debian("12", "bookworm"),
  perArch(
    "Fedora 44",
    (a) =>
      `https://download.fedoraproject.org/pub/fedora/linux/releases/44/Cloud/${a}/images/Fedora-Cloud-Base-Generic-44-1.7.${a}.qcow2`,
  ),
  perArch(
    "CentOS Stream 10",
    (a) => `https://cloud.centos.org/centos/10-stream/${a}/images/CentOS-Stream-GenericCloud-10-latest.${a}.qcow2`,
  ),
  perArch(
    "Rocky Linux 10",
    (a) => `https://dl.rockylinux.org/pub/rocky/10/images/${a}/Rocky-10-GenericCloud-Base.latest.${a}.qcow2`,
  ),
  perArch(
    "AlmaLinux 10",
    (a) => `https://repo.almalinux.org/almalinux/10/cloud/${a}/images/AlmaLinux-10-GenericCloud-latest.${a}.qcow2`,
  ),
  {
    label: "Arch Linux",
    urls: { x86_64: "https://geo.mirror.pkgbuild.com/images/latest/Arch-Linux-x86_64-cloudimg.qcow2" },
  },
  {
    label: "openSUSE Tumbleweed",
    urls: {
      x86_64: "https://download.opensuse.org/tumbleweed/appliances/openSUSE-Tumbleweed-Minimal-VM.x86_64-Cloud.qcow2",
    },
  },
];

/** The suggestions built for `arch`, with their URL for it. */
export function vmImagesFor(arch: string | undefined): { label: string; url: string }[] {
  const a = arch === "aarch64" ? "aarch64" : "x86_64";
  return VM_IMAGES.flatMap((i) => (i.urls[a] ? [{ label: i.label, url: i.urls[a] }] : []));
}
