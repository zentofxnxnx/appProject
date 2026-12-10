package ru.zentofxnx.config;

import java.time.Duration;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.web.client.RestClient;

@Configuration
public class HttpClientConfig {
    @Bean
    RestClient cveRestClient(RestClient.Builder builder) {
        var requestFactory = new SimpleClientHttpRequestFactory();
        requestFactory.setConnectTimeout(Duration.ofSeconds(5));
        requestFactory.setReadTimeout(Duration.ofSeconds(15));

        return builder
                .requestFactory(requestFactory)
                .baseUrl("https://cveawg.mitre.org/api")
                .defaultHeader("Accept", "application/json")
                .build();
    }

    @Bean
    RestClient cveDatasetRestClient(RestClient.Builder builder) {
        var requestFactory = new SimpleClientHttpRequestFactory();
        requestFactory.setConnectTimeout(Duration.ofSeconds(10));
        requestFactory.setReadTimeout(Duration.ofSeconds(90));

        return builder
                .requestFactory(requestFactory)
                .defaultHeader("Accept", "application/json")
                .defaultHeader("User-Agent", "cve-backend/1.0")
                .build();
    }

    @Bean(destroyMethod = "shutdown")
    ExecutorService cveRecordFetchExecutor() {
        return Executors.newFixedThreadPool(8);
    }

    @Bean(destroyMethod = "shutdown")
    ExecutorService cveSyncExecutor() {
        return Executors.newSingleThreadExecutor();
    }
}
