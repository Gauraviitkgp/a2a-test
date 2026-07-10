from __future__ import annotations

from typing import Any


BROAD_SOURCE_MODELS: dict[str, dict[str, Any]] = {
    "java": {
        "entry_markers": [
            "GetMapping", "PostMapping", "PutMapping", "PatchMapping", "DeleteMapping",
            "RequestMapping", "RestController", "Controller",
            "Path", "GET", "POST", "PUT", "PATCH", "DELETE",
            "KafkaListener", "RabbitListener", "JmsListener", "MessageMapping",
        ],
        "source_calls": [
            "getParameter", "getParameterMap", "getParameterValues",
            "getHeader", "getHeaders", "getCookies",
            "getInputStream", "getReader",
            "getenv", "getProperty",
            "readLine", "read", "next", "nextLine",
            "Files.readString", "Files.readAllBytes",
            "FileInputStream", "BufferedReader.readLine",
            "InputStream.read", "Socket.getInputStream",
        ],
        "source_fields": [
            "request", "headers", "params", "body", "cookies",
            "input", "payload", "message", "event", "record", "data", "query",
        ],
        "entry_param_is_source": True,
        "method_param_broad_origin": True,
    },

    "python": {
        "entry_markers": [
            "app.route", "app.get", "app.post", "app.put", "app.patch", "app.delete",
            "router.get", "router.post", "router.put", "router.patch", "router.delete",
            "api_view", "action", "task", "shared_task",
        ],
        "source_calls": [
            "request.args.get", "request.form.get", "request.values.get",
            "request.headers.get", "request.cookies.get", "request.files.get",
            "request.get_json", "request.json.get",
            "request.GET.get", "request.POST.get",
            "input", "os.getenv", "os.environ.get", "sys.argv",
            "open", "read", "readline", "recv", "recvfrom",
        ],
        "source_fields": [
            "request.args", "request.form", "request.values", "request.json",
            "request.data", "request.body", "request.headers", "request.cookies",
            "request.files", "request.GET", "request.POST", "request.FILES",
            "request.COOKIES", "request.META",
            "sys.argv", "os.environ",
            "payload", "message", "event", "body", "headers", "params", "query", "data",
        ],
        "entry_param_is_source": True,
        "method_param_broad_origin": True,
    },

    "javascript": {
        "entry_markers": [
            "app.get", "app.post", "app.put", "app.patch", "app.delete",
            "router.get", "router.post", "router.put", "router.patch", "router.delete",
            "createServer", "server.on", "socket.on", "consumer.on", "queue.process",
        ],
        "source_calls": [
            "req.get", "req.header", "process.env", "process.argv",
            "fs.readFile", "fs.readFileSync", "readFile", "readFileSync",
            "socket.on", "req.on", "process.stdin.on",
        ],
        "source_fields": [
            "req.query", "req.body", "req.params", "req.headers", "req.cookies",
            "req.files", "req.file",
            "request.query", "request.body", "request.params", "request.headers",
            "ctx.query", "ctx.request.body", "ctx.params", "ctx.headers",
            "event.body", "event.queryStringParameters", "event.pathParameters", "event.headers",
            "process.env", "process.argv",
            "payload", "message", "data", "body", "params", "headers",
        ],
        "entry_param_is_source": True,
        "method_param_broad_origin": True,
    },

    "typescript": {
        "entry_markers": [
            "app.get", "app.post", "app.put", "app.patch", "app.delete",
            "router.get", "router.post", "router.put", "router.patch", "router.delete",
            "Controller", "Get", "Post", "Put", "Patch", "Delete",
            "MessagePattern", "EventPattern", "SubscribeMessage",
        ],
        "source_calls": [
            "req.get", "req.header", "process.env", "process.argv",
            "fs.readFile", "fs.readFileSync", "readFile", "readFileSync",
        ],
        "source_fields": [
            "req.query", "req.body", "req.params", "req.headers", "req.cookies",
            "req.files", "request.query", "request.body", "request.params", "request.headers",
            "ctx.query", "ctx.request.body",
            "event.body", "event.queryStringParameters", "event.pathParameters", "event.headers",
            "process.env", "process.argv",
            "payload", "message", "data", "body", "params", "headers",
        ],
        "entry_param_is_source": True,
        "method_param_broad_origin": True,
    },

    "csharp": {
        "entry_markers": [
            "HttpGet", "HttpPost", "HttpPut", "HttpPatch", "HttpDelete",
            "Route", "ApiController", "FromQuery", "FromBody", "FromRoute",
            "FromHeader", "FromForm", "FunctionName", "QueueTrigger",
            "ServiceBusTrigger", "HttpTrigger",
        ],
        "source_calls": [
            "Console.ReadLine", "Environment.GetEnvironmentVariable",
            "ReadLine", "ReadToEnd", "ReadAsync", "Receive", "ReceiveAsync",
        ],
        "source_fields": [
            "Request.Query", "Request.Form", "Request.Body", "Request.Headers",
            "Request.Cookies", "Request.Files", "HttpContext.Request",
            "args", "payload", "message", "body", "headers", "query", "form",
        ],
        "entry_param_is_source": True,
        "method_param_broad_origin": True,
    },

    "c": {
        "entry_markers": ["main"],
        "source_calls": [
            "getenv", "scanf", "fscanf", "sscanf", "gets", "fgets",
            "getline", "getchar", "read", "fread", "recv", "recvfrom",
            "recvmsg", "accept",
        ],
        "source_fields": [
            "argv", "argc", "stdin", "buf", "buffer", "input",
            "data", "payload", "message",
        ],
        "entry_param_is_source": True,
        "method_param_broad_origin": True,
    },

    "cpp": {
        "entry_markers": ["main"],
        "source_calls": [
            "getenv", "scanf", "fscanf", "sscanf", "gets", "fgets",
            "getline", "getchar", "read", "fread", "recv", "recvfrom",
            "recvmsg", "accept", "cin", "std::cin", "std::getline",
            "ifstream", "std::ifstream",
        ],
        "source_fields": [
            "argv", "argc", "stdin", "buf", "buffer", "input",
            "data", "payload", "message",
        ],
        "entry_param_is_source": True,
        "method_param_broad_origin": True,
    },
}


def get_broad_source_model(language: str | None) -> dict[str, Any]:
    normalized = (language or "").lower().strip()

    aliases = {
        "js": "javascript",
        "jsx": "javascript",
        "ts": "typescript",
        "tsx": "typescript",
        "py": "python",
        "cs": "csharp",
        "c#": "csharp",
        "cc": "cpp",
        "cxx": "cpp",
        "c++": "cpp",
    }

    normalized = aliases.get(normalized, normalized)

    return BROAD_SOURCE_MODELS.get(
        normalized,
        {
            "entry_markers": [],
            "source_calls": [],
            "source_fields": [
                "request", "input", "payload", "message", "body",
                "headers", "params", "query", "data", "args",
            ],
            "entry_param_is_source": True,
            "method_param_broad_origin": True,
        },
    )