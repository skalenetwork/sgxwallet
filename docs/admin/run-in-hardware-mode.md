<!-- SPDX-License-Identifier: (AGPL-3.0-only OR CC-BY-4.0) -->

# Run in hardware secure mode

-   [Increase open file limit](#increase-open-file-limit)
-   [Docker Compose configuration](#docker-compose-configuration)
-   [Run sgxwallet in secure mode](#run-sgxwallet-in-secure-mode)
-   [Start, stop and upgrade sgxwallet containers](#start-stop-and-upgrade-sgxwallet-containers)
-   [Logging](#logging)

## Increase open file limit

sgxwallet requires an open file limit (`ulimit -n`) of at least 65535. In hardware mode, it checks the limit at startup and does not start if the limit is lower. Simulation builds skip this check. The check is also skipped when the environment variable `NO_ULIMIT_CHECK` is set; do not set it in production.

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
sudo docker compose exec sgxwallet bash -c 'ulimit -n'
```

Without this setting, the container inherits the limit from the host. If that limit is less than 65535, set it to 65535 by editing /etc/systemd/system.conf
and setting

```
DefaultLimitNOFILE=65535
```

Then reboot and check the limit again.


## Docker Compose configuration

Install Docker Compose:

```bash
sudo apt-get install docker.io docker-compose-v2
```

Edit `docker-compose.yml` as needed with the appropriate devices, command flags, and healthcheck. The compose files use host networking, so sgxwallet listens directly on the host's network interfaces. Its port numbers are fixed and cannot be changed in `docker-compose.yml`; see [Ports](#ports).

Note: All `docker compose` commands herein need to be issued from `run_sgx` directory. If running in simulation mode, use `run_sgx_sim`.

Note: sgxwallet places all its data into the `sgx_data` directory, which is created when sgxwallet is initialized.
**This directory must be backed up. Do not remove this directory!**

### Devices

sgxwallet needs one device, `/dev/sgx_enclave`, which the SGX driver built into Linux 5.11 and later provides. `docker-compose.yml` passes it to the container:

```yaml
devices:
  - "/dev/sgx_enclave"
```

To check that the device exists on the host, run

```bash
ls -l /dev/sgx_enclave
```

If the host runs a kernel older than 5.11 with Intel's separate SGX driver, the device is `/dev/isgx` instead; put that name in `docker-compose.yml`.

sgxwallet does not use `/dev/mei0` or `/dev/sgx_provision`, so do not pass them to the container.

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

From sgxwallet 1.11.0, `getServerOptions` reports the options the wallet runs with, including whether ZMQ key ownership (`-e`) is enforced (`effective.zmqKeyOwnershipEnforced`):

```bash
curl --cert sgx.crt --key sgx.key -X POST --data '{"jsonrpc":"2.0","id":1,"method":"getServerOptions","params":{}}' -H 'content-type:application/json;' https://<SGX_SERVER_IP>:1026 -k
```

`docker/start.sh` passes at most six arguments to sgxwallet and treats a leading `-t` as a request to run the test suite, so do not put `-t` first in `command:`.

Run the wallet with stdin detached, as the compose files do, and with `-y`, so that no prompt can block it.

### Healthcheck

The `healthcheck` in `docker-compose.yml` checks that sgxwallet answers requests. Every 30 seconds it asks the informational server on port 1030 for the wallet's configuration (`getServerConfiguration`):

```yaml
healthcheck:
  test: ["CMD", "curl", "-sf", "-m", "5", "-X", "POST",
         "-H", "content-type: application/json",
         "--data", "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"getServerConfiguration\",\"params\":{}}",
         "http://127.0.0.1:1030"]
  interval: 30s
  timeout: 10s
  retries: 3
  start_period: 180s
```

The request is read-only and needs no client certificate. sgxwallet starts port 1030 only after it has loaded the enclave, unsealed its storage key and started the JSON-RPC server, so an answer means startup has finished.

-   For the first 180 seconds after the container starts, failed checks do not count. Startup in hardware mode can take more than a minute, because sgxwallet first contacts Intel's whitelist server and runs a firewall check.
-   After three failed checks in a row, Docker marks the container `unhealthy`.

To see the health status, run

```bash
sudo docker compose ps
```

The healthcheck has limits:

-   Docker does not restart a container because it is `unhealthy`. The status is for you and your monitoring. If sgxwallet fails during startup, it exits, and `restart: unless-stopped` starts it again.
-   An answer on port 1030 does not prove that the enclave can still sign. To test signing, you need a key and a client certificate.

## Run sgxwallet in secure mode

Before the first start, set the sgxwallet version: in `run_sgx/docker-compose.yml`, replace `<VERSION_TAG>` in the `image:` line with the release tag you want to run. The available tags are listed on [Docker Hub](https://hub.docker.com/r/skalenetwork/sgxwallet_release/tags). Until you do, `docker compose` fails with an `invalid reference format` error.

Then start sgxwallet:

```bash
cd run_sgx; sudo docker compose up -d
```

To check that the server has started, run `sudo docker compose logs` and look for the line `SGX Server started on port 1026`.

If not, confirm that the SGX device drivers are correctly configured to the machine.

On the first start, sgxwallet creates its storage key and writes the backup key to `sgx_data/sgxwallet_backup_key.txt`. Store a copy of this key in a safe place outside the wallet machine, then securely delete the file:

```bash
sudo docker compose exec sgxwallet srm -vz sgx_data/sgxwallet_backup_key.txt
```

sgxwallet does not need the file to restart, because it keeps the storage key sealed in its database. You need the backup key again only to recover from a backup or to upgrade to a new image. Do not add `-b` to `command:` for normal operation: with `-b`, sgxwallet reads the key file on every start and does not start without it.

## Start, stop and upgrade sgxwallet containers

To run the server as a daemon, do

```bash
sudo docker compose up -d
```

To stop/start the server do

```bash
sudo docker compose stop
sudo docker compose start
```

To view server logs do

```bash
sudo docker compose logs
```

To upgrade sgxwallet to a different version:

A new image usually contains a different enclave build, which cannot unseal the storage key sealed by the old one. On its first start, the new image must restore the storage key from the backup key, using `-b`. Have the backup key ready. To keep a copy of the data to fall back on, back up `sgx_data` first; see [Backup procedure](backup-procedure.md).

1.  Stop the container:

```bash
sudo docker compose stop
```

2.  Write the backup key into `sgx_data/sgxwallet_backup_key.txt`.

3.  Edit `docker-compose.yml`: set the container tag and add `-b` to the flags the wallet already runs with. See [Command flags for recovery and upgrade](backup-procedure.md#command-flags-for-recovery-and-upgrade).

```yaml
image: skalenetwork/sgxwallet_release:<VERSION_TAG>
command: -y -d -e -b
```

4.  Pull and start the container:

```bash
sudo docker compose pull
sudo docker compose up -d
```

5.  Check that the new version has started. `sudo docker compose ps` should show the container as `healthy` within a few minutes, and `sudo docker compose logs` shows the version sgxwallet is running.

6.  Securely delete the backup key file:

```bash
sudo docker compose exec sgxwallet srm -vz sgx_data/sgxwallet_backup_key.txt
```

7.  Remove `-b` from `command:` in `docker-compose.yml` and apply the change:

```bash
sudo docker compose up -d
```

Docker Compose recreates the container without `-b`. sgxwallet now starts from the storage key that it has sealed in its database.

## Logging

By default, sgxwallet will log into default Docker logs, which are rotated into four files 10M each.
To send logs to an external syslog service, edit docker compose YAML file to specify logging configuration as

```yaml
logging:
  driver: syslog
  options:
    syslog-address: "tcp://SYSLOG_SERVER_IP:PORT"

```

See the Docker Compose documentation for more options.
