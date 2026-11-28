#!/usr/bin/env bash
# demo_archive_prefix: the start of every demo archive's name, the literal
# start of its name_template in .goreleaser.yaml. check-demo-archive.sh finds
# the built archive by it, check-demo-files.sh the archive's configuration.
demo_archive_prefix() {
  printf '%s' guardana-control-demo_
}
