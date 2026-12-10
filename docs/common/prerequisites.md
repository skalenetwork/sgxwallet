<!-- SPDX-License-Identifier: (AGPL-3.0-only OR CC-BY-4.0) -->

# SKALE sgxwallet Prerequisites

SGXWallet depends on several freely available software components. These must be installed and configured before running sgxwallet.
This document describes how to install and configure these required components.

> ---
> Table of contents:
> 1. [Recommended host system](#1-recommended-host-system)
> 2. [Docker engine & Docker Compose](#2-install-docker-engine)
> 3. [Internet connection](#3-verify-internet-connection)
> 4. [SGX support](#4-verify-sgx-support)
> ---

---

### 1. Recommended host system

SGXWallet has been tested and should be run on Ubuntu 24.04.

Sgxwallet may run on other Linux distributions, but the installation process is likely to be more complicated, and the use of other distributions is not supported by their respective communities at this time.

---

### 2. Install Docker engine

Docker Engine is pre-installed on Ubuntu 24.04. You can re-install it as described below

```bash
sudo apt-get install -y docker.io
```

To verify a correct installation, run `sudo docker run hello-world`

### 2.1 Install Docker Compose

```bash
sudo apt-get install -y docker-compose-v2
```

To verify a correct installation, run `docker compose version`

For details on Docker installation, see <https://docs.docker.com/engine/installation/linux/ubuntu> and <https://docs.docker.com/compose/install/#install-compose>

---

### 3. Verify Internet connection

Intel SGX automatically downloads enclave whitelist updates from

```
http://whitelist.trustedservices.intel.com/SGX/LCWL/Linux/sgx_white_list_cert.bin
```

Verify that your network and firewall configuration allows connections to this URL by
running 

```
curl  -I http://whitelist.trustedservices.intel.com/SGX/LCWL/Linux/sgx_white_list_cert.bin
```

 If you need to set advanced options, such as outgoing network proxy, edit "/etc/aesmd.conf" file in
 the sgxwallet docker container.  

---

### 4. Verify SGX support

Install cpuid and libelf-dev packages:

```bash
sudo apt-get install -y libelf-dev cpuid
```

Verify processor support of Intel SGX:

```bash
cpuid | grep SGX:
```

The printout should read: `SGX: Software Guard Extensions supported = true`
