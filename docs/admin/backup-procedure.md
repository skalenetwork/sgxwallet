<!-- SPDX-License-Identifier: (AGPL-3.0-only OR CC-BY-4.0) -->

# SGXWallet Backup Procedure

When SGXWallet is initialized, the server will write the backup key into `sgx_data/sgxwallet_backup_key.txt`.
**This key must be securely recorded and stored.**
Store a copy of this key in a safe place outside the wallet machine, then securely delete the file. From the `run_sgx` directory, run:

```bash
sudo docker compose exec sgxwallet srm -vz sgx_data/sgxwallet_backup_key.txt
```

sgxwallet does not need the file to restart, because it keeps the storage key sealed in its database. You need the backup key again only to recover from a backup or to upgrade to a new image, as described below.

Below are general instructions for a basic backup and recovery process.

## Backup SGXWallet (manual copy)

1.  Stop the container:

```bash
sudo docker compose down
```

2.  Copy the entire `sgx_data` directory.

## Command flags for recovery and upgrade

For a recovery or an upgrade, sgxwallet must restore its storage key from the backup key once. For that start only, add `-b` to the flags the wallet already runs with. With the default `docker-compose.yml`, the command becomes:

```yaml
command: -y -d -e -b
```

-   Remove `-b` again after the wallet has started, as the last steps below describe. With `-b`, sgxwallet reads `sgx_data/sgxwallet_backup_key.txt` on every start and does not start if the file is missing, so after you delete the key file, any restart with `-b` fails.
-   Do not add or remove `-e` during a recovery or upgrade. `-e` makes sgxwallet require signed ZMQ requests and record an owner for each key. Keys created while `-e` was off have no owner: if you turn `-e` on, the first node that signs with such a key claims it, but other ZMQ requests for it, such as DKG steps and public key requests, are rejected.
-   Certificates that nodes received before the recovery stay valid, because the certificate authority is restored with `sgx_data`. Add `-s` only if nodes must register new client certificates with this wallet, and allow port 1027 only from those nodes. Without `-s`, new certificate requests cannot currently be approved.

## Recover from backup

1.  Edit the `docker-compose.yml` and add the `-b` flag to recover from backup. See [Command flags for recovery and upgrade](#command-flags-for-recovery-and-upgrade).

```yaml
command: -y -d -e -b
```

2.  Copy the backed up `sgx_data` directory to the recovery `sgx_data` directory.
3.  Create file `sgx_data/sgxwallet_backup_key.txt` in the recovery directory and write the backup key into it.
4.  Execute:

```bash
sudo docker compose up -d
```

5.  Check that sgxwallet has started. `sudo docker compose ps` should show the container as `healthy` within a few minutes.
6.  Securely delete the backup key file:

```bash
sudo docker compose exec sgxwallet srm -vz sgx_data/sgxwallet_backup_key.txt
```

7.  Edit the `docker-compose.yml`, remove the `-b` flag, and apply the change:

```bash
sudo docker compose up -d
```

Docker Compose recreates the container without `-b`. sgxwallet now starts from the storage key that it has sealed in its database.

## Upgrade SGXWallet

To upgrade SGXWallet to a version with different enclave code, back up your data first, then start the new version once with `-b`. Make sure you have your backup key.

1.  Stop the container:

```bash
sudo docker compose down
```

2.  Copy the entire `sgx_data` directory.

3.  Edit the `docker-compose.yml`, set the image tag to the new version, and add the `-b` flag. See [Command flags for recovery and upgrade](#command-flags-for-recovery-and-upgrade).

```yaml
image: skalenetwork/sgxwallet_release:<VERSION_TAG>

command: -y -d -e -b
```

4.  Create file `sgx_data/sgxwallet_backup_key.txt` and write the backup key into it.
5.  Execute:

```bash
sudo docker compose up -d
```

6.  Check that sgxwallet has started. `sudo docker compose ps` should show the container as `healthy` within a few minutes.
7.  Securely delete the backup key file:

```bash
sudo docker compose exec sgxwallet srm -vz sgx_data/sgxwallet_backup_key.txt
```

8.  Edit the `docker-compose.yml`, remove the `-b` flag, and apply the change:

```bash
sudo docker compose up -d
```

Docker Compose recreates the container without `-b`. sgxwallet now starts from the storage key that it has sealed in its database.
