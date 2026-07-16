# ALPS UUID SHA-512 search

This searches UUIDv4 values of the form
`793870b2-xxxx-4xxx-yxxx-xxxx724d77ed`, where `y` is one of
`8`, `9`, `a`, or `b`. SHA-512 is applied to the UUID's 16 raw, network-order
bytes (the same bytes as Python's `uuid.UUID(...).bytes`). It is not applied to
the 36-character UUID text. A match has its first 33 digest bits set to zero.

The prefix comes from Chromium commit
[`cfb168170153be6ddba2a695f72409f9793870b2`](https://chromium.googlesource.com/chromium/src/+/cfb168170153be6ddba2a695f72409f9793870b2),
"Enable ALPS for HTTP/2". Its final eight hexadecimal digits are `793870b2`.

## Build and run

```bash
g++ -O3 -march=native -std=c++17 -pthread alps_pow.cpp -o alps-pow
./alps-pow --prefix 793870b2 --start 0 --count 8589934592 --threads "$(nproc)" --output result.txt
```

Do not run the full search on a low-performance local machine. The default
search space covers all 58 variable UUIDv4 bits. `--start` and `--count` split
it into independent contiguous ranges. No-match is a successful exit and
prints `NO_MATCH`; `--output` is created only when a match is found.

## GitHub Actions

The repository-root workflow is `.github/workflows/alps-pow.yml`. Open
**Actions -> Search ALPS UUID -> Run workflow** and keep `batch` at `0`. The
matrix runs 16 disjoint ranges totaling `2^33` candidates, which has about a
63.2% chance of finding at least one match. If it reports no match, rerun with
`batch` set to `1`, then `2`, and so on. Download the `shard-*` artifacts or
read the `collect` job log for the independently verified UUID and digest.
