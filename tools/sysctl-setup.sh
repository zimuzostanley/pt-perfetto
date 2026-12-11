#!/bin/sh
# Temporarily lets non-root users record Intel PT (user and kernel) and read
# kernel symbol addresses. Not persistent: a reboot restores the defaults.
# The system trace (ftrace) still needs root: run `sudo pt-perfetto record ...`.
#   Run:  sudo sh tools/sysctl-setup.sh
set -e
echo "was: $(sysctl kernel.perf_event_paranoid kernel.kptr_restrict | tr '\n' ' ')(set back with sysctl -w, or reboot)"
sysctl -w kernel.perf_event_paranoid=-1 kernel.kptr_restrict=0
