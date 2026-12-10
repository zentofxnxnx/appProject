package ru.zentofxnx.infrastructure.cvesource;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.List;
import java.util.regex.Pattern;
import org.springframework.stereotype.Service;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestClientResponseException;
import ru.zentofxnx.domain.model.Record;
import ru.zentofxnx.domain.port.RecordSource;
import ru.zentofxnx.application.exception.NotFoundException;
import ru.zentofxnx.application.exception.ExternalServiceException;
import ru.zentofxnx.application.exception.InvalidIdException;

@Service
public class OrgRecordSource implements RecordSource {
    private static final Pattern CVE_ID_PATTERN = Pattern.compile("^CVE-\\d{4}-\\d{4,}$");

    private final RestClient restClient;
    private final RecordParser parser;

    public OrgRecordSource(RestClient cveRestClient, RecordParser parser) {
        this.restClient = cveRestClient;
        this.parser = parser;
    }

    public Record getById(String rawId) {
        String id = rawId.toUpperCase();
        if (!CVE_ID_PATTERN.matcher(id).matches()) {
            throw new InvalidIdException("Expected an ID such as CVE-2021-44228");
        }

        try {
            JsonNode record = restClient.get()
                    .uri("/cve/{id}", id)
                    .retrieve()
                    .body(JsonNode.class);
            if (record == null) {
                throw new ExternalServiceException("CVE.org returned an empty record", null);
            }
            return parser.parse(record, id);
        } catch (HttpClientErrorException.NotFound exception) {
            throw new NotFoundException(id);
        } catch (RestClientResponseException exception) {
            throw new ExternalServiceException(
                    "CVE.org request failed with HTTP " + exception.getStatusCode().value(),
                    exception
            );
        } catch (ExternalServiceException exception) {
            throw exception;
        } catch (RestClientException exception) {
            throw new ExternalServiceException("Could not retrieve a CVE record from CVE.org", exception);
        }
    }

    public List<Record> getByIds(List<String> ids) {
        if (ids == null || ids.isEmpty() || ids.size() > 20) {
            throw new InvalidIdException("Provide between 1 and 20 CVE IDs");
        }
        return ids.stream().map(this::getById).toList();
    }
}
