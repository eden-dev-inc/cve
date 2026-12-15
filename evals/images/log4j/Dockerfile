FROM docker.io/library/eclipse-temurin:21.0.13_9-jdk-noble@sha256:d2dc319ca7faa4020d7d0364e097b23cca26e51e9867ddcc7e2dbf333367f939
WORKDIR /opt/log4j
ADD --checksum=sha256:f1810a4704ccce019d02bba029dc02a4f2ac0c997f647b465e7d409c1927f822 https://repo.maven.apache.org/maven2/org/apache/logging/log4j/log4j-api/2.26.1/log4j-api-2.26.1.jar api.jar
ADD --checksum=sha256:2ec8c3bf5a6d7c89be8620116a2fc973f7dda1ad0261ad393c4d4726edfd3dcb https://repo.maven.apache.org/maven2/org/apache/logging/log4j/log4j-core/2.26.1/log4j-core-2.26.1.jar core.jar

RUN --network=none chmod 0444 *.jar && jar tf core.jar | grep -qx 'org/apache/logging/log4j/core/Logger.class'
USER 65534:65534
CMD ["jar", "--describe-module", "--file", "core.jar"]
