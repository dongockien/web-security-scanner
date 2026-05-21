import re

with open('cmd/api/main.go', 'r', encoding='utf-8') as f:
    code = f.read()

code = code.replace(
    'scanService := service.NewScanService(scanRepo, outboxRepo, producer)',
    'scanService := service.NewScanService(scanRepo, producer)'
)

with open('cmd/api/main.go', 'w', encoding='utf-8') as f:
    f.write(code)
