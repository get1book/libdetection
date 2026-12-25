# libdetection independent C harness

Purpose: establish a behavioral baseline of the library itself (PR #105)
before any LuaJIT FFI / OpenResty integration.

## Build
```
cmake .. -DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
  -DLIBWALLARMMISC_INCLUDE_DIR=/path/to/libwallarmmisc/include \
  -DLIBWALLARMMISC_CONFIG_INCLUDE_DIR=/path/to/libwallarmmisc/include \
  -DCMAKE_BUILD_TYPE=Release
make -j4
gcc -O2 -Wall -Iinclude -I/path/to/libwallarmmisc/include \
  harness/baseline.c -Lbuild/lib -ldetection \
  -Wl,-rpath,$PWD/build/lib -o harness/baseline
./harness/baseline | tee harness/baseline.txt
```

## Notes
- Real API order: detect_init -> detect_open -> detect_start ->
  detect_add_data(fin=true) -> detect_has_attack -> detect_stop -> detect_close.
- Conservative lifecycle: detect_init once per worker, never detect_deinit().
- See baseline.txt for measured verdicts, lifecycle stress and latency.
