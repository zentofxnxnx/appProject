FROM maven:3.9.11-eclipse-temurin-25 AS build

WORKDIR /workspace

COPY src/backend/pom.xml ./pom.xml
RUN mvn --batch-mode --no-transfer-progress dependency:go-offline

COPY src/backend/src ./src
RUN mvn --batch-mode --no-transfer-progress verify

FROM eclipse-temurin:25-jre

WORKDIR /app
RUN mkdir -p /app/data && chown -R 10001:0 /app
COPY --from=build --chown=10001:0 /workspace/target/backend-0.0.1-SNAPSHOT.jar /app/app.jar

USER 10001:0
EXPOSE 8080

ENTRYPOINT ["java", "-jar", "/app/app.jar"]
