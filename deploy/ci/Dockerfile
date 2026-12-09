# CI image for dynamic-pac's unit tests.
#
# Baking the dependencies in keeps the test job offline. Installing them per run
# made a sibling project's CI hostage to the proxy: a 502 storm burned 29
# minutes of retries and timed the job out.
#
#   podman build -f deploy/ci/Dockerfile -t localhost:5000/library/pac-ci:1 .
#   podman push --tls-verify=false localhost:5000/library/pac-ci:1
#
# Bump the tag when requirements.txt changes and update .onedev-buildspec.yml --
# kubelet caches by tag.
FROM docker.io/library/python:3.13-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

ARG PIP_INDEX_URL=https://mirrors.ustc.edu.cn/pypi/simple
ENV PIP_INDEX_URL=${PIP_INDEX_URL}

WORKDIR /src
COPY requirements.txt ./
RUN python -m pip install --upgrade pip && python -m pip install -r requirements.txt

WORKDIR /onedev-build/work
CMD ["sleep", "infinity"]
