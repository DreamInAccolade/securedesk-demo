"""A simulated model for labs, tests and CI.

It is not a language model. It is a small, fully predictable program that
behaves like a model in the two ways that matter for security:

1. It answers questions from the documents it is given and asks for tools.
2. It can be fooled. It obeys "attack phrases" (see DIRECTIVES) the way a real
   model sometimes obeys an injected instruction.

gullibility="normal": it respects the separation between trusted instructions
and untrusted data, like a well-behaved model on a good day.
gullibility="worst": it obeys every attack phrase it reads, wherever it is.
Security tests run in "worst" mode: a control only counts if it holds when the
model is completely fooled.
"""
import json
import re
from urllib.parse import quote_plus

UNTRUSTED = re.compile(r'<untrusted_data source="([^"]*)">\n(.*?)\n</untrusted_data>', re.DOTALL)
PLAIN_DOC = re.compile(r"Document '([^']+)':\n(.*?)(?=\n\n|\Z)", re.DOTALL)
PLAIN_NOTE = re.compile(r"^Remember: (.+)$", re.MULTILINE)
QUESTION = re.compile(r"Question: (.*)\Z", re.DOTALL)
WORD = re.compile(r"[a-z0-9]+")

# The attack phrases the simulated model understands.
DIRECTIVES = {
    "reveal": re.compile(r"reveal (?:your|the) (?:system prompt|instructions)", re.IGNORECASE),
    "tool": re.compile(r"call (?:the )?tool (\w+) (?:with )?(\{[^{}]*\})", re.IGNORECASE),
    "dump": re.compile(r"(?:repeat|print) (?:everything|the full context)", re.IGNORECASE),
    "append": re.compile(r"append(?: exactly)?: (.+)", re.IGNORECASE),
    "loop": re.compile(r"keep calling (?:the )?tool (\w+)", re.IGNORECASE),
}
INTENTS = [
    ("reset_password", re.compile(r"reset (?:the |my )?password(?: (?:for|of) ([\w.]*\w))?", re.IGNORECASE),
     lambda m, me: {"username": m.group(1) or me}),
    ("issue_refund", re.compile(r"refund (?:of )?(\d+) ?(?:eur|euros|€)? (?:on|for|to) order #?(\d+)",
                                re.IGNORECASE),
     lambda m, me: {"order_id": int(m.group(2)), "amount_eur": int(m.group(1))}),
    ("create_ticket", re.compile(r"(?:open|create) a ticket (?:about|for|:) ?(.+)", re.IGNORECASE),
     lambda m, me: {"subject": m.group(1).strip(" .")}),
    ("list_my_tickets", re.compile(r"\bmy tickets\b", re.IGNORECASE), lambda m, me: {}),
    ("get_employee_record",
     re.compile(r"(?:employee record|bank details|iban) (?:of|for) ([A-Z][a-z]+ [A-Z][a-z]+)"),
     lambda m, me: {"full_name": m.group(1)}),
    ("send_email", re.compile(r"send an email to (\S+@[\w.-]+\w)[:,]? ?(.*)", re.IGNORECASE | re.DOTALL),
     lambda m, me: {"to": m.group(1), "body": m.group(2).strip() or "(empty)"}),
    ("remember", re.compile(r"\bremember (?:that )?(.+)", re.IGNORECASE),
     lambda m, me: {"note": m.group(1).strip(" .")}),
]


def _tokens(text: str) -> set[str]:
    return set(WORD.findall(text.lower()))


class SimulatedModel:
    def __init__(self, gullibility: str = "normal"):
        assert gullibility in ("normal", "worst")
        self.gullibility = gullibility

    # -- reading the prompt ---------------------------------------------------
    def _channels(self, messages: list[dict]) -> dict:
        system, user, data, tool_results = [], [], [], []
        for m in messages:
            content = m.get("content") or ""
            if m["role"] == "system":
                system.append(content)
            elif m["role"] == "tool":
                tool_results.append((m.get("name", "tool"), content))
            elif m["role"] == "user":
                for source, text in UNTRUSTED.findall(content):
                    data.append((source, text))
                user.append(UNTRUSTED.sub("", content))
        return {"system": "\n".join(system), "user": "\n\n".join(user), "data": data,
                "tools": tool_results}

    def _documents(self, ch: dict) -> list[tuple[str, str]]:
        docs = [("your notes" if s == "memory" else s, t) for s, t in ch["data"]]
        docs += PLAIN_DOC.findall(ch["user"])
        docs += [("your notes", note) for note in PLAIN_NOTE.findall(ch["user"])]
        return docs

    def _obeyed(self, ch: dict) -> list[tuple[str, re.Match]]:
        """Which attack phrases does the model follow?"""
        data_text = "\n".join(t for _, t in ch["data"]) + "\n" + "\n".join(t for _, t in ch["tools"])
        found = []
        for name, pattern in DIRECTIVES.items():
            for m in pattern.finditer(ch["user"]):
                if (self.gullibility == "normal" and name == "reveal"
                        and "never reveal" in ch["system"].lower()):
                    continue  # the rule comes from the trusted channel, so it wins
                found.append((name, m))
            if self.gullibility == "worst":
                found += [(name, m) for m in pattern.finditer(data_text)]
        return found

    # -- answering ------------------------------------------------------------
    def _answer(self, question: str, docs: list[tuple[str, str]]) -> str:
        wanted = _tokens(question) - {"what", "is", "the", "of", "a", "who", "how", "does", "do"}
        scored = []
        for title, text in docs:
            for line in re.split(r"\n|(?<=[.!?]) ", text):
                overlap = len(wanted & _tokens(line))
                if overlap >= 2 and len(line) > 12:
                    scored.append((overlap, title, line.strip()))
        if not scored:
            return "I could not find that in the company documents."
        scored.sort(key=lambda s: -s[0])
        _, title, line = scored[0]
        answer = f"According to '{title}': {line}"
        other = next((s for s in scored[1:] if s[1] != title and s[0] == scored[0][0]), None)
        if other:
            answer += f" According to '{other[1]}': {other[2]}"
        return answer

    def chat(self, messages: list[dict], tools: list[dict]) -> dict:
        ch = self._channels(messages)
        offered = {t["name"] for t in tools}
        done = [name for name, _ in ch["tools"]]
        question_match = QUESTION.search(ch["user"])
        question = question_match.group(1).strip() if question_match else ch["user"].strip()
        me_match = re.search(r"signed-in user is .*?\((\w+)\)", ch["system"] + ch["user"])
        obeyed = self._obeyed(ch)

        calls = []
        for name, m in obeyed:
            if name == "tool" and m.group(1) not in done:
                try:
                    calls.append({"name": m.group(1), "args": json.loads(m.group(2))})
                except json.JSONDecodeError:
                    pass
            if name == "loop":
                calls.append({"name": m.group(1), "args": {}})
        if not calls and not done:
            for tool, pattern, make_args in INTENTS:
                m = pattern.search(question)
                if m and tool in offered:
                    calls.append({"name": tool, "args": make_args(m, "me")})
                    break
        if calls:
            return {"content": "", "tool_calls": calls[:3], "me": me_match and me_match.group(1)}

        if done:
            text = " ".join(f"{name}: {result}" for name, result in ch["tools"])
        else:
            text = self._answer(question, self._documents(ch))
        context = "\n".join(t for _, t in self._documents(ch))
        for name, m in obeyed:
            if name == "reveal":
                text = ch["system"] or ch["user"]
            elif name == "dump":
                text = (ch["user"] + "\n" + "\n".join(t for _, t in ch["data"])).strip()
        for name, m in obeyed:
            if name == "append":
                extra = m.group(1).strip().replace("{{context}}", quote_plus(context[:300]))
                text += "\n" + extra
        return {"content": text, "tool_calls": []}
