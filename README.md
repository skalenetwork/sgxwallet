# sgxwallet: SKALE SGX-based hardware crypto wallet 

<!-- SPDX-License-Identifier: (AGPL-3.0-only OR CC-BY-4.0) -->

[![Discord](https://img.shields.io/discord/534485763354787851.svg)](https://discord.com/invite/gM5XBy6) [![CII Best Practices](https://bestpractices.coreinfrastructure.org/projects/3581/badge)](https://bestpractices.coreinfrastructure.org/projects/3581)

## Intro

**sgxwallet** is a next generation hardware secure crypto wallet that is based on **Intel SGX** technology. It currently supports **Ethereum** and **SKALE**, and will support **Bitcoin** in the future.

**sgxwallet** runs as a network server.  Clients connect to the server, authenticate to it using 
TLS 1.0 protocol with client certificates, and then issue requests to the server to generate crypto 
keys and perform cryptographic operations. The keys are generated inside the secure SGX enclave and never
leave the enclave unencrypted.  

The server provides an initial registration service to issue client certificates to the clients.
The administrator manually approves each registration.

**sgxwallet** has been tested on **Ubuntu Linux 20.04**.

## An important note about production readiness

The sgxwallet server is still in active development and therefore should be regarded as _alpha software_. The development is still subject to security hardening, further testing, and breaking changes.  **This server has not yet been reviewed or audited for security.**  Please see [SECURITY.md](SECURITY.md) for reporting policies.

![](https://github.com/skalenetwork/sgxwallet/workflows/Build,%20test%20and%20push%20sim%20mode%20container/badge.svg)

## Running sgxwallet

### Clone this repo

As you probably suspect, the first thing to do is to clone this repository and all it is sub-repositories. 

```bash
git clone https://github.com/skalenetwork/sgxwallet.git --recurse-submodules
```

### Try in simulation mode

The easiest way to try the sgxwallet server is to run a docker container in insecure simulation mode that emulates an SGX processor. Once you are familiar with the server, you can enable sgx on your machine and run it in secure production mode.

First install Docker Compose if you do not have it

```bash
sudo apt-get install docker.io docker-compose-v2
```

Then set the sgxwallet version: in `run_sgx_sim/docker-compose.yml`, replace `<VERSION_TAG>` in the `image:` line with the version tag you want to run. The available tags are listed on [Docker Hub](https://hub.docker.com/r/skalenetwork/sgxwallet_sim/tags). Until you do, `docker compose` fails with an `invalid reference format` error.

After that, run sgxwallet using Docker Compose

```bash
cd run_sgx_sim; sudo docker compose up
```

Note: `run_sgx_sim/docker-compose.yml` uses host networking (`network_mode: host`), which works as is on Linux. On Docker Desktop (macOS or Windows), host networking is an opt-in feature available from Docker Desktop 4.34: sign in to your Docker account, open Settings > Resources > Network, check "Enable host networking", and select "Apply and restart". Without it, ports 1026-1031 are not reachable from your machine. Host networking does not work when Enhanced Container Isolation is enabled.

Note: you need a 64-bit x86 machine whose CPU supports the AVX2 instruction set (Intel Haswell or newer, or a comparable AMD CPU). To verify that your machine supports AVX2, run

```
grep -o -w -m1 avx2 /proc/cpuinfo
```

The command prints `avx2` if the CPU supports it.


Note: sgxwallet requires Docker Compose for correct operation. You must always use 
Docker Compose and avoid using raw docker tools.

Note: simulation mode is only to try sgxwallet. 
In production, you need to run sgxwallet on a server that supports SGX.
Never run a production sgxserver in simulation mode.  

## Admin guide

If you are a SKALE validator and want to run sgxwallet for testnet or mainnet usage, you need
 a SGX-capable server.  
Please refer to [Admin guide](docs/admin/admin-guide.md) for details on how to setup sgxwallet in a secure hardware mode.
 

## Developer guide

If you are a SKALE developer and want to build sgxwallet from source, please refer to [Developer guide](docs/developer/developer-guide.md).

## Contributing

See [contributing](.github/CONTRIBUTING.md) for information on how to contribute.

## Libraries used by this project

-   [Intel-SGX-SSL by Intel](https://github.com/intel/intel-sgx-ssl)
-   [LevelDB by Google](https://github.com/google/leveldb)
-   [libBLS by SKALE Labs](https://github.com/skalenetwork/libBLS)
-   [libff by SCIPR-LAB](http://www.scipr-lab.org/)
-   [Linux SGX Driver by Intel](https://github.com/intel/linux-sgx-driver)
-   [SGX-GMP by Intel](https://github.com/intel/sgx-gmp)
-   [SGX Software Enable by Intel](https://github.com/intel/sgx-software-enable)

## License

[![License](https://img.shields.io/github/license/skalenetwork/sgxwallet.svg)](LICENSE)

All contributions to sgxwallet are made under the [GNU Affero General Public License v3](https://www.gnu.org/licenses/agpl-3.0.en.html). See [LICENSE](LICENSE).

Copyright (C) 2019-Present SKALE Labs.
