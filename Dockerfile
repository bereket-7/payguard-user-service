FROM eclipse-temurin:17-jre
COPY target/user-service-*.jar /app.jar
ENTRYPOINT ["java","-jar","/app.jar"]
