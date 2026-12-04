# Image of the opt-in JetBrains UI test (scripts/jetbrains-ui-test.sh): the
# pinned JDK image of scripts/gradle-jetbrains.sh plus a virtual X display
# (Xvfb) and the libraries a full IDE needs to open its windows.
FROM eclipse-temurin:21.0.13_9-jdk-noble@sha256:a2e61ec9e2e4d5c7aa885412400319f9299abe4d8189f42ec3bec48708c576a6
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      xvfb xauth libxrender1 libxtst6 libxi6 libxrandr2 libfreetype6 fontconfig fonts-dejavu-core git \
 && rm -rf /var/lib/apt/lists/*
