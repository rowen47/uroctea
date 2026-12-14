# Build, install, and troubleshoot

Build with `make -j2` from a path without spaces. Use `make BUILD=build-local -j2` for a separate build directory and `CXX=clang++` to select a compiler with C++20 and a compatible standard library. The audited build used GCC 13.3.0 on Ubuntu 24.04 x86-64. The frozen guest used GCC 14.2.0 on Debian 13. Other toolchains are unverified. The build does not download dependencies.

The CLI can run directly from `build/uroct`. For an optional per-user install, make sure no existing path will be overwritten:

```sh
mkdir -p "$HOME/.local/bin"
test ! -e "$HOME/.local/bin/uroct" && test ! -L "$HOME/.local/bin/uroct" &&
  install -m 0755 build/uroct "$HOME/.local/bin/uroct"
```

Add that directory to PATH if necessary. To remove the copy you installed, run `rm -- "$HOME/.local/bin/uroct"`. The demo and deployment helper run from the extracted source tree and accept `--binary` to select a build. The static library is `build/liburoctea.a`, with public headers under `include/`.

To verify a release archive, place its checksum sidecar alongside it and run `sha256sum -c uroctea-v0.6.2-experimental.tar.gz.sha256`. Extract it into an empty directory. `VERSION`, `SOURCE_COMMIT` and `VALIDATED_SOURCE_COMMIT` identify the export. The release packager uses the checked-in allowlist, Git archive metadata and gzip without a timestamp or filename header. Run `python3 tools/package_release.py build` from the corresponding Git checkout to regenerate it with the same Git and gzip tooling.

| Symptom | Check |
| --- | --- |
| Missing yaml-cpp or nlohmann/json | Verify the development headers and `pkg-config --modversion yaml-cpp` in your build environment. Debian packages are `libyaml-cpp-dev`, `nlohmann-json3-dev`, and `pkg-config`. |
| Missing Linux headers | Use the Linux UAPI development headers, such as Debian `linux-libc-dev`. |
| Reference tests cannot start | `make reference` uses `iptables-xml` to decode fixture rules offline. Debian packages it with `iptables`. `make test` needs no firewall tool. |
| Report already exists | Give the helper a new output directory or fresh JSON and HTML filenames. |
| Exit 3 or incomplete verification | Inspect missing capture fields, unsupported rules, unresolved paths and analysis budgets. Check that the topology and firewall capture describe the same deployment state. |
| Capture file rejected by the deployment gate | Keep relative paths beneath the snapshot directory. Each existing capture asset must have a matching digest when collection metadata is supplied. |
| `wrong_endpoint` | Review the first packet's local INPUT trace and terminal node. The named target did not receive it. The model has no host application listener inventory. |

Run the public offline and reference suites with `make test reference`. To run both with ASan and UBSan in a separate build directory:

```sh
make -j2 BUILD=build-sanitize \
  CXXFLAGS='-std=c++20 -O1 -g1 -Wall -Wextra -Wpedantic -MMD -MP -fsanitize=address,undefined -fno-omit-frame-pointer -fno-pie' \
  LDFLAGS='-fsanitize=address,undefined -no-pie' test reference
```

In a tracing sandbox where LeakSanitizer cannot run, use `ASAN_OPTIONS=detect_leaks=0` and record the reduced coverage.
