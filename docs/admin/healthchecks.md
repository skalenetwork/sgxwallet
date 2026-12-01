<!-- SPDX-License-Identifier: (AGPL-3.0-only OR CC-BY-4.0) -->

# SGXServer healthchecks

-   [Check JSON-RPC server](#check-json-rpc-server)
-   [Check Secure Enclave part](#check-secure-enclave-part)

## Check JSON-RPC server

To verify JSON-RPC server inside SGXWallet is up running execute one of the following commands:

```bash
curl --cert <PATH_TO_CERTS>/file.crt --key <PATH_TO_CERTS>/file.key -X POST --data '{"jsonrpc":"2.0","id":1,"method":"getServerStatus","params":{}}' -H 'content-type:application/json;' <YOUR_SGX_SERVER_URL> -k
```

```bash
curl --cert <PATH_TO_CERTS>/file.crt --key <PATH_TO_CERTS>/file.key -X POST --data '{"jsonrpc":"2.0","id":2,"method":"getServerVersion","params":{}}' -H 'content-type:application/json;' <YOUR_SGX_SERVER_URL> -k
```

If server does not respond or response contains error message then you should restart your SGXWallet.

If sgxwallet runs with `-n` or `-0`, the JSON-RPC server uses plain HTTP on port 1029 instead of HTTPS on port 1026, and does not check client certificates. Send the same requests, including the ones below, to `http://<SGX_SERVER_IP>:1029` without `--cert`, `--key` and `-k`, for example:

```bash
curl -X POST --data '{"jsonrpc":"2.0","id":1,"method":"getServerStatus","params":{}}' -H 'content-type:application/json;' http://<SGX_SERVER_IP>:1029
```

From sgxwallet 1.11.0 two informational calls report the options the server runs with and a summary of the client certificates it has issued:

```bash
curl --cert <PATH_TO_CERTS>/file.crt --key <PATH_TO_CERTS>/file.key -X POST --data '{"jsonrpc":"2.0","id":7,"method":"getServerOptions","params":{}}' -H 'content-type:application/json;' <YOUR_SGX_SERVER_URL> -k
```

```bash
curl --cert <PATH_TO_CERTS>/file.crt --key <PATH_TO_CERTS>/file.key -X POST --data '{"jsonrpc":"2.0","id":8,"method":"getIssuedCertificatesInfo","params":{}}' -H 'content-type:application/json;' <YOUR_SGX_SERVER_URL> -k
```

## Check Secure Enclave part

To verify Secure Enclave part of SGXWallet is configured and initialized in a proper way run following commands:

1.  Import a BLS key share and sign a message hash with it:

```bash
curl --cert <PATH_TO_CERTS>/file.crt --key <PATH_TO_CERTS>/file.key -X POST --data '{"jsonrpc":"2.0","id":3,"method":"importBLSKeyShare","params":{"keyShare":"0xe632f7fde2c90a073ec43eaa90dca7b82476bf28815450a11191484934b9c3f", "keyShareName":"BLS_KEY:SCHAIN_ID:123456789:NODE_ID:0:DKG_ID:0"}}' -H 'content-type:application/json;' <YOUR_SGX_SERVER_URL> -k
```

```bash
curl --cert <PATH_TO_CERTS>/file.crt --key <PATH_TO_CERTS>/file.key -X POST --data '{"jsonrpc":"2.0","id":4,"method":"blsSignMessageHash","params":{"keyShareName":"BLS_KEY:SCHAIN_ID:123456789:NODE_ID:0:DKG_ID:0", "t":1, "n":1, "messageHash":"09c6137b97cdf159b9950f1492ee059d1e2b10eaf7d51f3a97d61f2eee2e81db"}}' -H 'content-type:application/json;' <YOUR_SGX_SERVER_URL> -k
```

2.  Import an ECDSA key and sign a message hash with it:

```bash
curl --cert <PATH_TO_CERTS>/file.crt --key <PATH_TO_CERTS>/file.key -X POST --data '{"jsonrpc":"2.0","id":5,"method":"importECDSAKey","params":{"key":"0xe632f7fde2c90a073ec43eaa90dca7b82476bf28815450a11191484934b9c3f", "keyName":"NEK:abcdef"}}' -H 'content-type:application/json;' <YOUR_SGX_SERVER_URL> -k
```

```bash
curl --cert <PATH_TO_CERTS>/file.crt --key <PATH_TO_CERTS>/file.key -X POST --data '{"jsonrpc":"2.0","id":6,"method":"ecdsaSignMessageHash","params":{"keyName":"NEK:abcdef", "base":16, "messageHash":"09c6137b97cdf159b9950f1492ee059d1e2b10eaf7d51f3a97d61f2eee2e81db"}}' -H 'content-type:application/json;' <YOUR_SGX_SERVER_URL> -k
```

### Expected errors on repeated runs

The two import calls save their test keys in the wallet's database, where they stay after the check. When you run the check again, both imports fail because a key with the same name already exists:

| Call | `status` | `errorMessage` contains |
|------|----------|-------------------------|
| `importBLSKeyShare` | `-8` | `Key share with this name already exists` |
| `importECDSAKey` | `-23` | `Name already exists` |

These two errors are expected and do not mean that SGXWallet is misconfigured. The signing calls use the keys saved on the first run, so `blsSignMessageHash` and `ecdsaSignMessageHash` must still succeed with `status` `0`.

Apart from these expected errors, any error during one of the calls means that SGXWallet is misconfigured and will not work as you expect. Please try to run SGXWallet in backup mode.

### Delete the test BLS key

To remove the test BLS key share after the check, call `deleteBlsKey` with its name:

```bash
curl --cert <PATH_TO_CERTS>/file.crt --key <PATH_TO_CERTS>/file.key -X POST --data '{"jsonrpc":"2.0","id":9,"method":"deleteBlsKey","params":{"blsKeyName":"BLS_KEY:SCHAIN_ID:123456789:NODE_ID:0:DKG_ID:0"}}' -H 'content-type:application/json;' <YOUR_SGX_SERVER_URL> -k
```

On success, the response contains `"deleted":true` and `"status":0`. After that, the next `importBLSKeyShare` check succeeds again.

**Use exactly this key name.** `deleteBlsKey` deletes any BLS key whose name you pass, and a deleted key cannot be restored without a backup of `sgx_data`.

The test ECDSA key `NEK:abcdef` cannot be deleted, because sgxwallet has no call that deletes ECDSA keys.
