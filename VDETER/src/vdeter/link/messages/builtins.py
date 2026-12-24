"""Stage 1 승인 Message codec의 단일 명시 등록 지점."""

from __future__ import annotations

from ...common.results import Ok
from ...profiles.messages import PROJECT_DEFINED_MESSAGE_SOURCE
from ...profiles.models import RegistryScope, SourceReference, SupportStatus
from .registry import MessageCodecEntry, create_message_registry
from .type_0 import Type0Codec
from .type_1 import Type1Codec
from .type_4 import Type4Codec
from .type_13 import Type13Codec
from .type_20 import Type20Codec
from .type_21 import Type21Codec
from .type_22 import Type22Codec
from .type_74 import Type74Codec
from .type_75 import Type75Codec
from .type_76 import Type76Codec
from .type_81 import Type81Codec
from .type_90 import Type90Codec
from .type_92 import Type92Codec
from .type_93 import Type93Codec


_BUILTINS = (
    (Type0Codec, "Table 36"),
    (Type4Codec, "Table 37"),
    (Type13Codec, "Table 38"),
    (Type20Codec, "Table 42"),
    (Type21Codec, "Table 45"),
    (Type22Codec, "Table 46"),
    (Type74Codec, "Table 49"),
    (Type75Codec, "Table 50"),
    (Type76Codec, "Table 51"),
    (Type81Codec, "§A4-4.9.13"),
    (Type90Codec, "Table 39"),
    (Type92Codec, "Table 40"),
    (Type93Codec, "Table 41"),
)


#: VDETER 프로젝트 정의 확장 Message. ITU-R 출처를 복사하지 않으며 표준 Message가 아니다.
#: registry의 operational scope는 실행 가능 범위만 뜻하고 표준화를 뜻하지 않는다.
#: 출처 표기는 Message metadata catalogue와 같은 값을 쓴다 (alignment 검사 대상).
_PROJECT_DEFINED = ((Type1Codec, PROJECT_DEFINED_MESSAGE_SOURCE),)


def register_builtin_codecs(registry) -> object:
    """운영 scope에 승인된 13개 표준 codec과 프로젝트 정의 Type 1을 명시적으로 등록한다.

    Type 1 등록은 codec 조회만 가능하게 할 뿐 인증 기능을 켜지 않는다. 기능은 profile
    capability가 결정하며, 일반 encode allowlist에는 Type 1이 들어가지 않는다.
    """

    if registry.scope is RegistryScope.TEST:
        return Ok(registry.entry_count())
    for codec_type, location in _BUILTINS:
        codec = codec_type()
        result = registry.register(
            MessageCodecEntry(
                message_type=codec.message_type(),
                codec=codec,
                codec_ref=f"vdeter.link.messages.type_{codec.message_type()}.{codec_type.__name__}",
                dto_name=codec.dto_type().__name__,
                scope=RegistryScope.OPERATIONAL,
                support_status=SupportStatus.SUPPORTED,
                source=SourceReference(
                    document="ITU-R M.2092-2",
                    edition="02/2026",
                    location=location,
                ),
            )
        )
        if result.is_err:
            return result
    for codec_type, source in _PROJECT_DEFINED:
        codec = codec_type()
        result = registry.register(
            MessageCodecEntry(
                message_type=codec.message_type(),
                codec=codec,
                codec_ref=f"vdeter.link.messages.type_{codec.message_type()}.{codec_type.__name__}",
                dto_name=codec.dto_type().__name__,
                scope=RegistryScope.OPERATIONAL,
                support_status=SupportStatus.SUPPORTED,
                source=source,
            )
        )
        if result.is_err:
            return result
    return Ok(registry.entry_count())


def build_message_registry(scope: RegistryScope, content_version: str = "stage1-link-0.5.3"):
    registry = create_message_registry(scope, content_version)
    result = register_builtin_codecs(registry)
    if result.is_err:
        return result
    return Ok(registry)
