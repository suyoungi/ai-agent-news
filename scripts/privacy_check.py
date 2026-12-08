#!/usr/bin/env python3
"""공개 전 개인정보·비밀값 검사.

git이 추적하는 모든 텍스트 파일(스테이징된 파일 포함)을 훑어
이메일, 전화번호, 주민등록번호, API 키·토큰, 세션 링크처럼
공개되면 안 되는 문자열이 있으면 종료 코드 1로 끝난다.
찾은 값은 로그에도 남지 않도록 가려서 출력한다.
"""
import hashlib
import re
import subprocess
import sys
from pathlib import Path

SELF = Path(__file__).resolve()

# 글자로 읽을 수 없는 파일은 내용을 검사할 수 없어 막는다.
# 사람이 직접 확인한 파일만 경로와 내용 지문(SHA-256)을 함께 적어 통과시킨다.
# 파일을 바꾸면 지문이 달라져 다시 막히므로, 새 파일을 확인한 뒤 지문을 고쳐 적는다.
ALLOWED_BINARY = {
    "docs/demo.gif": "9abcc7d921aa1c51cafc006340f6c91a9ee19cc0f62bef3226a74bd4458930ad",  # README의 설명 영상
}

# 기사 주소 속 일련번호를 개인 번호로 잘못 잡지 않도록,
# 아래 규칙은 URL을 지운 줄에만 적용한다. 키·토큰 규칙은 URL 안도 검사한다.
URL = re.compile(r"https?://[^\s)\]>\"']+")
OUTSIDE_URL_ONLY = {"휴대전화 번호", "유선전화 번호", "주민등록번호", "카드번호 형태", "긴 무작위 문자열"}

# 공개되어도 되는 주소(자동 생성 noreply 주소)만 허용한다.
ALLOWED_EMAIL = re.compile(r"(^noreply@|@users\.noreply\.github\.com$)", re.I)

RULES = [
    ("이메일 주소", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")),
    ("휴대전화 번호", re.compile(r"(?<!\d)01[016789][-. ]?\d{3,4}[-. ]?\d{4}(?!\d)")),
    ("유선전화 번호", re.compile(r"(?<!\d)0(?:2|[3-6]\d)[-. ]\d{3,4}[-. ]\d{4}(?!\d)")),
    ("국제 전화번호", re.compile(r"\+82[-. ]?\d{1,2}[-. ]?\d{3,4}[-. ]?\d{4}")),
    ("주민등록번호", re.compile(r"(?<!\d)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])[-. ]?[1-8]\d{6}(?!\d)")),
    ("카드번호 형태", re.compile(r"(?<!\d)\d{4}[- ]\d{4}[- ]\d{4}[- ]\d{4}(?!\d)")),
    ("Anthropic/OpenAI 키", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}")),
    ("GitHub 토큰", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})")),
    ("AWS 액세스 키", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Google API 키", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}")),
    ("Slack 토큰", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("Supabase 키", re.compile(r"\bsb_(?:secret|publishable)_[A-Za-z0-9_-]{10,}|\bsbp_[A-Za-z0-9]{20,}")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}")),
    ("개인 키 블록", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("Bearer 토큰", re.compile(r"\bBearer\s+[A-Za-z0-9._~+/-]{20,}")),
    ("키/비밀번호 대입", re.compile(
        r"(?i)\b(?:api[_-]?key|secret|token|passwd|password|비밀번호|access[_-]?key)\b"
        r"\s*[:=]\s*['\"]?[A-Za-z0-9._~+/=-]{8,}")),
    ("URL 안의 인증정보", re.compile(r"[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s:@]+@")),
    ("Claude 세션 링크", re.compile(r"claude\.ai/(?:code/)?(?:session|chat)[_/][A-Za-z0-9_-]+")),
    ("로컬 경로", re.compile(r"(?:/home/[A-Za-z0-9._-]+/|/Users/[A-Za-z0-9._-]+/|[A-Z]:\\Users\\)")),
    ("긴 무작위 문자열", re.compile(r"(?<![A-Za-z0-9/_.=-])(?=[A-Za-z0-9+_-]*\d)(?=[A-Za-z0-9+_-]*[a-z])(?=[A-Za-z0-9+_-]*[A-Z])[A-Za-z0-9+_-]{40,}(?![A-Za-z0-9/_.=-])")),
]


def mask(text: str) -> str:
    if len(text) <= 6:
        return "*" * len(text)
    return text[:3] + "*" * (len(text) - 5) + text[-2:]


def tracked_files():
    out = subprocess.run(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        check=True, capture_output=True,
    ).stdout.decode("utf-8")
    return [Path(p) for p in out.split("\0") if p]


def main() -> int:
    findings = []
    for path in tracked_files():
        if not path.is_file() or path.resolve() == SELF:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            if ALLOWED_BINARY.get(path.as_posix()) == digest:
                continue
            findings.append((path, 0, "텍스트가 아닌 파일", path.name))
            continue
        for lineno, line in enumerate(text.splitlines(), 1):
            no_url = URL.sub(" ", line)
            for label, pattern in RULES:
                target = no_url if label in OUTSIDE_URL_ONLY else line
                for m in pattern.finditer(target):
                    value = m.group(0)
                    if label == "이메일 주소" and ALLOWED_EMAIL.search(value):
                        continue
                    findings.append((path, lineno, label, mask(value)))

    if findings:
        print("공개하면 안 될 수 있는 내용을 찾았습니다. 커밋·푸시를 중단하세요.\n")
        for path, lineno, label, shown in findings:
            print(f"  {path}:{lineno}  [{label}]  {shown}")
        return 1
    print("개인정보·비밀값 검사 통과")
    return 0


if __name__ == "__main__":
    sys.exit(main())
