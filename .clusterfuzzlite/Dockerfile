# SPDX-License-Identifier: MIT
# ClusterFuzzLite build image. Base image pinned by digest (Scorecard
# Pinned-Dependencies); Dependabot's docker ecosystem keeps it current.
FROM gcr.io/oss-fuzz-base/base-builder-python@sha256:63ec2069b22b836288c00fca89029c41e14d08590f022fe3386d091c25d79c98
COPY . $SRC/yocto-security-tools
WORKDIR $SRC/yocto-security-tools
COPY .clusterfuzzlite/build.sh $SRC/
