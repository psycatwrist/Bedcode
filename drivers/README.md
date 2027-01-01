# NetHat Drivers (`drivers/`)

`Bedrock` (capture & transmit) and `Bedcode` (decode, `.bedins` schema & packet synthesis) **never depend on each other**. Any application connects them using a thin **driver** from this folder.

```text
drivers/
├── README.md                    # Architecture & compile instructions
├── c/
│   ├── nethat_bridge.h          # Public C bridge API linking Bedrock + Bedcode
│   └── nethat_bridge.c          # Capture->Decode and Build->Inject driver helpers
├── python/
│   └── nethat_sdk.py            # Python REST/SSE driver for Alpine Terminal & scripts
└── web/
    ├── http.js                  # Base fetch transport driver
    ├── capture_driver.js        # Capture, filter & interface REST driver
    ├── stream_driver.js         # Live SSE packet/stats stream driver
    ├── inject_driver.js         # Schema, synthesis & scheduled injection driver
    ├── terminal_driver.js       # Multi-session Alpine PTY REST/SSE driver
    ├── rules_driver.js          # .bedins rule index REST driver
    └── bedpy_driver.js          # Multi-instance Bedpy scripting REST driver
```

## Compile the C Bridge Driver

Assuming `libbedrock.a` and `libbedcode.a` are built/installed:

```bash
gcc -std=c11 -Wall -Wextra -O2 \
  -I/path/to/Bedrock/include -I/path/to/Bedcode/include -Idrivers/c \
  drivers/c/nethat_bridge.c your_app.c \
  -lbedrock -lbedcode -lpcap -o your_app
```
