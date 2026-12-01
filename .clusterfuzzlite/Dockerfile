# SPDX-License-Identifier: MIT
# ClusterFuzzLite build image. Base image pinned by digest (Scorecard
# Pinned-Dependencies); Dependabot's docker ecosystem keeps it current.
FROM gcr.io/oss-fuzz-base/base-builder-python@sha256:febf673cdf02b4bce82d4fcc62e3fefcb3a8699e120f89ed65337a7c47782daa
COPY . $SRC/yocto-security-tools
WORKDIR $SRC/yocto-security-tools
COPY .clusterfuzzlite/build.sh $SRC/
