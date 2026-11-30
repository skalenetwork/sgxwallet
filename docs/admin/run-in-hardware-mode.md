<!-- SPDX-License-Identifier: (AGPL-3.0-only OR CC-BY-4.0) -->

# Run in hardware secure mode

-   [Increase max process limit](#increase-max-process-limit)
-   [Docker Compose configuration](#docker-compose-configuration)
-   [Run sgxwallet in secure mode](#run-sgxwallet-in-secure-mode)
-   [Start, stop and upgrade sgxwallet containers](#start-stop-and-upgrade-sgxwallet-containers)
-   [Logging](#logging)

## Increase max process limit

sgxwallet requires an open file limit (`ulimit -n`) of at least 65535. It checks the limit at startup and does not start if the limit is lower.

The `docker-compose.yml` files in `run_sgx` and `run_sgx_sim` set this limit for the sgxwallet container, so you do not need to change it on the host:

```yaml
ulimits:
  nofile:
    soft: 65535
    hard: 65535
```

Keep this setting when you edit `docker-compose.yml`. If you start the container with `docker run` instead, pass `--ulimit nofile=65535:65535`.

To display the limit inside the running container, run from the `run_sgx` or `run_sgx_sim` directory

```bash
sudo docker-compose exec sgxwallet bash -c 'ulimit -n'
```

Without this setting, the container inherits the limit from the host. If that limit is less than 65535, set it to 65535 by editing /etc/systemd/system.conf
and setting

```
DefaultLimitNOFILE=65535
```

Then reboot and check the limit again.


## Docker Compose configuration

Install docker-compose:

```bash
sudo apt-get install docker.io docker-compose
```

Edit `docker-compose.yml` as needed with the appropriate devices, ports, command flags, and healthcheck.

### Devices

On Linux kernel >= 5.11, the device name should be /dev/sgx_enclave

Otherwise, it is usually set to `/dev/mei0`.
Please make sure to specify the correct device in `docker-compose.yml` .

### Ports

sgxwallet operates on the following network ports:

-   1026 (https)
-   1027 (http for initial SSL certification signing)
-   1028 (localhost for admin)
-   1029 (http only operation, with `-n` or `-0`)
-   1030 (http for informational requests, all interfaces, no authentication)
-   1031 (zmq)

Open 1026 and 1031 only to the nodes that use this wallet. 1027 must be reachable only by the nodes that register with this wallet. 1028 listens on localhost only. 1030 listens on all interfaces without authentication and lists key names, so firewall it.

### Command Flags

| Flag     | Description |
|----------|-------------|
| `-h`     | Display help message with available flags. |
| `-c`     | Skip client certificate verification. |
| `-s`     | Automatically sign client certificates without requiring human confirmation. |
| `-d`     | Enable debug-level output. |
| `-v`     | Enable verbose mode: turn on debug output |
| `-V`     | Enable detailed verbose mode (includes both debug and trace-level output). |
| `-n`     | Start the SGXWalletServer using HTTP instead of HTTPS. |
| `-b`     | Restore from a backup. Requires entry of the backup key. |
| `-y`     | Do not ask user to acknowledge receipt of backup key. |
| `-e`     | Check whether one who is trying to access the key is the same user who created it (Ownership is checked via SSL certificate for now. Deleting old SSL     certificates and trying to access the keys created before will cause the error!) |
| `-T`     | Generate test keys. |
| `-t<N>`  | Set the thread pool size (`<N>`) for intra-request parallelization in SGX operations that support it (e.g., `getDecryptionShares`). `N` must be an integer within the range \([1, 32]\) <br>**Example:** `-t8` for 8 threads, `-t16` for 16 threads. |

### Verify the running configuration

From sgxwallet 1.10.4, `getServerOptions` reports the options the wallet runs with, including whether ZMQ key ownership (`-e`) is enforced (`effective.zmqKeyOwnershipEnforced`):

```bash
curl --cert sgx.crt --key sgx.key -X POST --data '{"jsonrpc":"2.0","id":1,"method":"getServerOptions","params":{}}' -H 'content-type:application/json;' https://<SGX_SERVER_IP>:1026 -k
```

`docker/start.sh` passes at most six arguments to sgxwallet and treats a leading `-t` as a request to run the test suite, so do not put `-t` first in `command:`.

Run the wallet with stdin detached, as the compose files do, and with `-y`, so that no prompt can block it.

### Healthcheck

Healthcheck devices should match the same devices specified under `devices`.

Note: All docker-compose commands herein need to be issued from `run_sgx` directory. If running in simulation mode, use `run_sgx_sim`.

Note: sgxwallet places all its data into the `sgx_data` directory, which is created when sgxwallet is initialized.
**This directory must be backed up. Do not remove this directory!**

## Run sgxwallet in secure mode

```bash
cd run_sgx; sudo docker-compose up -d
```

The server should display: "SGX Server started".

If not, confirm that the SGX device drivers are correctly configured to the machine.

## Start, stop and upgrade sgxwallet containers

To run the server as a daemon, do

```bash
sudo docker-compose up -d
```

To stop/start the server do

```bash
sudo docker-compose stop
sudo docker-compose start
```

To view server logs do

```bash
sudo docker-compose logs
```

To upgrade sgxwallet to a different version:

1.  First stop the container:

```bash
sudo docker-compose stop
```

2.  Edit `docker-compose.yml` with the appropriate container tag:

```yaml
image: skalenetwork/sgxwallet:<TAG>
```

3.  Pull and start the container:

```bash
sudo docker-compose pull
sudo docker-compose up
```

## Logging

By default, sgxwallet will log into default Docker logs, which are rotated into four files 10M each.
To send logs to an external syslog service, edit docker compose YAML file to specify logging configuration as

```yaml
logging:
  driver: syslog
  options:
    syslog-address: "tcp://SYSLOG_SERVER_IP:PORT"

```

See docker-compose documentation for more options.
