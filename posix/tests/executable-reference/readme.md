# Native signed executable references

This opt-in integration fixture exercises the actual AppCore API, libc fork/
spawn runtime, capability broker, signed installed package graph and native
image replacement. It is not part of the production image or SDK.

Build from the mochiOS workspace root with a matching native toolchain and an
SDK assembled from the current libc runtime (published shared.9 is too old):

```sh
mmake native-test-services
python3 services/posix/tests/executable-reference/build.py \
  --sdk-metadata out/newlib-port/sdk/share/app-build.json \
  --target-directory out/native-fixtures/target
python3 services/posix/tests/executable-reference/stage.py \
  --stage /absolute/path/to/private-vm-stage \
  --sdk /absolute/path/to/sdk \
  --native-directory out/native-fixtures/target/x86_64-unknown-mochios/release \
  --msign out/mmake/host-tools/release/msign
```

- [Staging, execution and verification](docs/integration.md)
