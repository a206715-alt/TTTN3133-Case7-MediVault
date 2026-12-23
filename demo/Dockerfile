# MediVault Case Study 7 - isolated before/after security lab.
# Ubuntu 24.04 supplies GCC 13, OpenJDK 21 and Python 3, matching the
# versions recorded in demo/evidence/demo-output.txt.
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive \
    MEDIVAULT_IN_CONTAINER=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        gcc \
        g++ \
        openjdk-21-jdk-headless \
        python3 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY run_demo.py ./
COPY src ./src
COPY demo ./demo

RUN mkdir -p build results demo/evidence

CMD ["python3", "run_demo.py", "--inside"]
