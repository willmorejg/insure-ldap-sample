# The sample member portal. Build context: this directory.
#   podman build -t insure-ldap-sample .
# The image build runs the tests (against a fake token service, so sf-ldap-sync need not be running).

FROM docker.io/library/eclipse-temurin:25-jdk AS build
WORKDIR /src
COPY app/gradlew app/settings.gradle app/build.gradle app/gradle.properties ./
COPY app/gradle ./gradle
RUN ./gradlew --no-daemon -q dependencies > /dev/null || true
COPY app/src ./src
RUN ./gradlew --no-daemon build

FROM docker.io/library/eclipse-temurin:25-jre
WORKDIR /app
COPY --from=build /src/build/quarkus-app/ /app/
# /app/data holds the policies database (a volume in compose.yaml).
RUN mkdir -p /app/data && chown -R 1001:0 /app
USER 1001
EXPOSE 8086
ENTRYPOINT ["java", "-jar", "/app/quarkus-run.jar"]
