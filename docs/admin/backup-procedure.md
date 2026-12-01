<!-- SPDX-License-Identifier: (AGPL-3.0-only OR CC-BY-4.0) -->

# SGXWallet Backup Procedure

When SGXWallet is initialized, the server will write the backup key into `sgx_data/sgxwallet_backup_key.txt`.
**This key must be securely recorded and stored.**  
Be sure to store a copy of this key in a safe place.

Below are general instructions for a basic backup and recovery process.

## Backup SGXWallet (manual copy)

1.  Stop the container:

```bash
sudo docker compose down
```

2.  Copy the entire `sgx_data` directory.

## Recover from backup

1.  Edit the `docker-compose.yml` and add the `-b` flag to recover from backup.

```yaml
command: -s -y -d -b
```

2.  Copy the backed up `sgx_data` directory to the recovery `sgx_data` directory.
3.  Create file `sgx_data/sgxwallet_backup_key.txt` in the recovery directory and write the backup key into it.
4.  Execute:

```bash
sudo docker compose up -d
```

## Upgrade SGXWallet

To upgrade SGXWallet to the version with different enclave code you need to backup your data first and then start SGXWallet in backup mode. To do this please follow the instructions:

Ensure you have your backup key.

1.  Stop the container:

```bash
sudo docker compose down
```

2.  Copy the entire `sgx_data` directory.

3.  Edit the `docker-compose.yml` and add the `-b` flag to recover from backup and set the image tag to the new version.

```yaml
image: skalenetwork/sgxwallet_release:<VERSION_TAG>

command: -s -y -d -b
```

4.  Copy the backed up `sgx_data` directory to the recovery `sgx_data` directory.
5.  Create file `sgx_data/sgxwallet_backup_key.txt` in the recovery directory and write the backup key into it.
6.  Execute:

```bash
sudo docker compose up -d
```
