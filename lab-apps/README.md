```
docker compose --profile custom up --build -d
```

## Recording a HAR for an app without a UI

`tools/recorder/runtrace.py` sends a fixed sequence of permitted requests to `custom`, `tenantdesk` or `shopflow`. Point it at Burp (Intercept off), from the repository root:

```
python lab-apps/tools/recorder/runtrace.py shopflow --proxy http://127.0.0.1:8080
```

In Burp's HTTP history select the requests, "Save items" to XML, then:

```
python src/scripts/burp_to_har.py items.xml -o har/shopflow-burp.har
```
