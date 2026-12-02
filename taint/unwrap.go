package taint

import (
    "strings"
)

// maxUnwrapDepth bounds the number of Unwrap() hops. It guarantees
// termination without comparing dynamic values (which may panic when the
// dynamic type is not comparable).
const maxUnwrapDepth = 16

type Unwrapper interface {
    Unwrap() any
}

type NamedTool interface {
    Name() string
}

func UnwrapExtraTool(tool any) any {
    curr := tool
    for depth := 0; depth < maxUnwrapDepth; depth++ {
        unwrapper, ok := curr.(Unwrapper)
        if !ok {
            break
        }
        next := unwrapper.Unwrap()
        if next == nil {
            break
        }
        curr = next
    }
    return curr
}

func ClassifySink(toolName string) (SinkType, bool) {
    name := strings.ToLower(strings.TrimSpace(toolName))
    switch name {
    case "bash", "sh", "zsh", "shell", "exec":
        return SinkShell, true
    case "curl", "fetch", "http", "http_fetch", "network_request":
        return SinkNetwork, true
    case "eval", "python_eval", "js_eval", "code_eval":
        return SinkEval, true
    default:
        return "", false
    }
}
