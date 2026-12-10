<!-- SPDX-License-Identifier: (AGPL-3.0-only OR CC-BY-4.0) -->

# Enabling SGX

## Verify Intel SGX is enabled in BIOS

Enter BIOS by pressing the BIOS key during boot.
The BIOS key varies by manufacturer and could be F10, F2, F12, F1, DEL, or ESC.

Usually Intel SGX is disabled by default.

To enable:

-   find the Intel SGX feature in BIOS Menu
    (it is usually under the "Advanced" or "Security" menu)
-   Set SGX in BIOS as `enabled` (preferably) or `software-controlled`.
-   save your BIOS settings and exit BIOS.

## Enable "software-controlled" SGX

Software-controlled means that SGX needs to be enabled by running a utility.

This repo includes the **_sgx_enable_** utility. To enable SGX run:

```bash
sudo ./sgx_enable
```

Note: if `sgx_enable` does not run on your system, rebuild the
sgx-software-enable utility before use by typing:

```bash
cd sgx-software-enable;
make
```

## Check the SGX driver

What you need to do depends on the Linux kernel version. To print it, run

```bash
uname -r
```

### Linux kernel 5.11 and later

Linux 5.11 and later include the SGX driver, so you do not need to install one. Ubuntu 24.04, the recommended host system, is in this group.

After you have enabled SGX in BIOS and rebooted, check that the driver has created the device that sgxwallet uses:

```bash
ls -l /dev/sgx_enclave
```

The `docker-compose.yml` in `run_sgx` passes this device to the sgxwallet container. See [Devices](../admin/run-in-hardware-mode.md#devices).

If `/dev/sgx_enclave` does not exist:

-   Check that the processor supports Flexible Launch Control (FLC). The built-in driver works only on processors with FLC. The following command prints `sgx_lc` if the processor supports it:

    ```bash
    grep -o -w -m1 sgx_lc /proc/cpuinfo
    ```

    If it prints nothing, you need a processor with FLC to run sgxwallet on this kernel.

-   Check the kernel log for SGX messages:

    ```bash
    sudo dmesg | grep -i sgx
    ```

    If there are no SGX messages, SGX is probably not enabled. Check the BIOS settings described above.

Do not install Intel's separate SGX driver on these kernels.

### Linux kernel older than 5.11

Older kernels need Intel's separate SGX driver, which creates the device `/dev/isgx`.

Install make and gcc if you do not have it:

```bash
apt-get install build-essential
```

Run the following command:

```bash
cd scripts; sudo ./sgx_linux_x64_driver_2.11.b6f5b4a.bin; cd ..
```

Alternatively, other driver versions may be downloaded from Intel.
Please note that version `2.11.b6f5b4a` is what is currently supported.

Reboot you machine after driver install. Do `ls /dev/isgx` to check that `isgx` device is properly installed.
If you do not see the `isgx` device, you need to troubleshoot your driver installation.

If driver installation fails, you can also try installing driver from the
Intel github repository. Do

```bash
git clone https://github.com/intel/linux-sgx-driver
```

And then follow instructions in README.md

## Troubleshooting Installation

### Troubleshooting on Linux kernel 5.11 and later

-   sgxwallet needs the device `/dev/sgx_enclave`. A `/dev/sgx/` directory
    may also exist; this is normal, so do not remove any driver.
-   If `/dev/sgx_enclave` is missing, follow the checks in
    [Linux kernel 5.11 and later](#linux-kernel-511-and-later).
    Do not install Intel's separate SGX driver.

### Troubleshooting on Linux kernel older than 5.11

-   If the message `intel_sgx: SGX is not enabled` appears in `/var/log/syslog`,
    enable Intel SGX in BIOS.
-   Make sure you have the device `/dev/isgx` (and not `/dev/sgx`). If you have
    `/dev/sgx`, a different SGX driver is installed; remove it, then install the
    driver as described in
    [Linux kernel older than 5.11](#linux-kernel-older-than-511).
