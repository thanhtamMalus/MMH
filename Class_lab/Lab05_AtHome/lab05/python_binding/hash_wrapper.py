"""Cross-platform Python ctypes wrapper for the OpenSSL 3 C++ `hash` library."""

from __future__ import annotations

import ctypes
import os
import sys
from pathlib import Path
from typing import Optional, Union

BufferLike = Union[bytes, bytearray, memoryview]

_DLL_DIR_HANDLES: list[object] = []

HASH_OK = 0
HASH_ERR_INVALID_ARG = -1
HASH_ERR_UNKNOWN_ALG = -2
HASH_ERR_IO = -3
HASH_ERR_OPENSSL = -4
HASH_ERR_BUF_SMALL = -5

_DEFAULT_OUT_BUFFER_CAP = 4096


class HashError(RuntimeError):
    """Raised when the underlying native hash library reports an error."""

    def __init__(self, code: int, message: str) -> None:
        super().__init__(f"{message} (code={code})")
        self.code = code


def _add_windows_dll_dir(path: Path) -> None:
    if sys.platform != "win32" or not hasattr(os, "add_dll_directory"):
        return
    if path.is_dir():
        handle = os.add_dll_directory(str(path.resolve()))
        _DLL_DIR_HANDLES.append(handle)


def _register_openssl_bin_dirs() -> None:
    if sys.platform != "win32":
        return
    openssl_bin = os.environ.get("OPENSSL_BIN", "").strip()
    if openssl_bin:
        for entry in openssl_bin.split(os.pathsep):
            entry = entry.strip()
            if entry:
                _add_windows_dll_dir(Path(entry))


def _register_path_openssl_fallback() -> None:
    if sys.platform != "win32":
        return
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        entry = entry.strip()
        if not entry:
            continue
        p = Path(entry)
        if p.is_dir() and any(p.glob("libcrypto*.dll")):
            _add_windows_dll_dir(p)


def _candidate_library_names() -> list[str]:
    if sys.platform == "win32":
        return ["hash.dll", "libhash.dll"]
    if sys.platform == "darwin":
        return ["libhash.dylib", "libhash.so"]
    return ["libhash.so"]


def _find_library_path() -> Optional[Path]:
    names = _candidate_library_names()
    search_dirs: list[Path] = []

    env_dir = os.environ.get("HASH_LIB_DIR", "").strip()
    if env_dir:
        for entry in env_dir.split(os.pathsep):
            if entry.strip():
                search_dirs.append(Path(entry.strip()))

    here = Path(__file__).resolve().parent
    lab_root = here.parent
    search_dirs.extend([
        lab_root / "build" / "bin",
        lab_root / "build" / "bin" / "Release",
        lab_root / "build" / "bin" / "Debug",
        lab_root / "build" / "Release",
        lab_root / "build" / "Debug",
        lab_root / "build",
        here,
        Path.cwd(),
        Path.cwd() / "build" / "bin",
    ])

    for directory in search_dirs:
        if not directory.is_dir():
            continue
        for name in names:
            candidate = directory / name
            if candidate.is_file():
                return candidate.resolve()

    return None


def _load_native_library() -> ctypes.CDLL:
    _register_openssl_bin_dirs()

    lib_path = _find_library_path()
    if lib_path is not None:
        _add_windows_dll_dir(lib_path.parent)
        try:
            return ctypes.CDLL(str(lib_path))
        except OSError:
            if sys.platform == "win32":
                _register_path_openssl_fallback()
                return ctypes.CDLL(str(lib_path))
            raise

    # Fall back to standard OS dynamic loader search paths
    last_err: Optional[OSError] = None
    for name in _candidate_library_names():
        try:
            return ctypes.CDLL(name)
        except OSError as exc:
            last_err = exc

    if sys.platform == "win32":
        _register_path_openssl_fallback()
        for name in _candidate_library_names():
            try:
                return ctypes.CDLL(name)
            except OSError as exc:
                last_err = exc

    raise FileNotFoundError(
        "Could not locate native hash library (hash.dll / libhash.so). "
        "Build the CMake project or set HASH_LIB_DIR (and OPENSSL_BIN on Windows)."
    ) from last_err


_LIB = _load_native_library()


class _HashCtxOpaque(ctypes.Structure):
    pass


_HASH_CTX_P = ctypes.POINTER(_HashCtxOpaque)
_UCHAR_P = ctypes.POINTER(ctypes.c_uint8)
_SIZE_T_P = ctypes.POINTER(ctypes.c_size_t)

# const char *hash_openssl_version(void);
_LIB.hash_openssl_version.argtypes = []
_LIB.hash_openssl_version.restype = ctypes.c_char_p

# const char *hash_strerror(int err);
_LIB.hash_strerror.argtypes = [ctypes.c_int]
_LIB.hash_strerror.restype = ctypes.c_char_p

# int hash_alg_info(const char *alg, size_t *default_out_len, int *is_xof);
_LIB.hash_alg_info.argtypes = [ctypes.c_char_p, _SIZE_T_P, ctypes.POINTER(ctypes.c_int)]
_LIB.hash_alg_info.restype = ctypes.c_int

# int hash_digest(const char *alg, const uint8_t *data, size_t data_len,
#                 uint8_t *out, size_t out_cap, size_t requested_out_len,
#                 size_t *actual_out_len);
_LIB.hash_digest.argtypes = [
    ctypes.c_char_p,
    ctypes.c_char_p,
    ctypes.c_size_t,
    ctypes.c_char_p,
    ctypes.c_size_t,
    ctypes.c_size_t,
    _SIZE_T_P,
]
_LIB.hash_digest.restype = ctypes.c_int

# int hash_digest_file(const char *alg, const char *filepath,
#                      uint8_t *out, size_t out_cap, size_t requested_out_len,
#                      size_t *actual_out_len);
_LIB.hash_digest_file.argtypes = [
    ctypes.c_char_p,
    ctypes.c_char_p,
    ctypes.c_char_p,
    ctypes.c_size_t,
    ctypes.c_size_t,
    _SIZE_T_P,
]
_LIB.hash_digest_file.restype = ctypes.c_int

# hash_ctx_t *hash_ctx_new(const char *alg);
_LIB.hash_ctx_new.argtypes = [ctypes.c_char_p]
_LIB.hash_ctx_new.restype = _HASH_CTX_P

# int hash_ctx_update(hash_ctx_t *ctx, const uint8_t *data, size_t data_len);
_LIB.hash_ctx_update.argtypes = [_HASH_CTX_P, ctypes.c_char_p, ctypes.c_size_t]
_LIB.hash_ctx_update.restype = ctypes.c_int

# int hash_ctx_final(hash_ctx_t *ctx, uint8_t *out, size_t out_cap,
#                    size_t requested_out_len, size_t *actual_out_len);
_LIB.hash_ctx_final.argtypes = [
    _HASH_CTX_P,
    ctypes.c_char_p,
    ctypes.c_size_t,
    ctypes.c_size_t,
    _SIZE_T_P,
]
_LIB.hash_ctx_final.restype = ctypes.c_int

# int hash_ctx_reset(hash_ctx_t *ctx);
_LIB.hash_ctx_reset.argtypes = [_HASH_CTX_P]
_LIB.hash_ctx_reset.restype = ctypes.c_int

# void hash_ctx_free(hash_ctx_t *ctx);
_LIB.hash_ctx_free.argtypes = [_HASH_CTX_P]
_LIB.hash_ctx_free.restype = None


def _check_rc(rc: int) -> None:
    if rc != HASH_OK:
        msg_bytes = _LIB.hash_strerror(rc)
        msg = msg_bytes.decode("utf-8", errors="replace") if msg_bytes else "Native error"
        raise HashError(rc, msg)


def _to_bytes_arg(data: BufferLike) -> tuple[bytes, int]:
    if isinstance(data, bytes):
        return data, len(data)
    if isinstance(data, (bytearray, memoryview)):
        raw = bytes(data)
        return raw, len(raw)
    raise TypeError(f"Expected bytes, bytearray, or memoryview, got {type(data).__name__}")


def openssl_version() -> str:
    """Return the OpenSSL version string reported by the native library."""
    ver = _LIB.hash_openssl_version()
    return ver.decode("utf-8", errors="replace") if ver else ""


def alg_info(alg: str) -> tuple[int, bool]:
    """Return (default_output_bytes, is_xof) for the given algorithm name."""
    def_len = ctypes.c_size_t(0)
    is_xof = ctypes.c_int(0)
    rc = _LIB.hash_alg_info(alg.encode("utf-8"), ctypes.byref(def_len), ctypes.byref(is_xof))
    _check_rc(rc)
    return int(def_len.value), bool(is_xof.value)


def digest(alg: str, data: BufferLike, outlen: int = 0) -> bytes:
    """Compute a one-shot digest using the native library."""
    if outlen < 0:
        raise ValueError("outlen must be non-negative")
    raw, data_len = _to_bytes_arg(data)
    cap = max(outlen, 64) if outlen <= _DEFAULT_OUT_BUFFER_CAP else outlen
    out_buf = ctypes.create_string_buffer(cap)
    written = ctypes.c_size_t(0)

    rc = _LIB.hash_digest(
        alg.encode("utf-8"),
        raw,
        data_len,
        out_buf,
        cap,
        outlen,
        ctypes.byref(written),
    )
    _check_rc(rc)
    return out_buf.raw[: written.value]


def hexdigest(alg: str, data: BufferLike, outlen: int = 0) -> str:
    """Return the lowercase hexadecimal digest string."""
    return digest(alg, data, outlen=outlen).hex()


def digest_file(alg: str, filepath: Union[str, os.PathLike[str]], outlen: int = 0) -> bytes:
    """Compute a streaming file digest (64 KiB buffer in C++) via the native library."""
    if outlen < 0:
        raise ValueError("outlen must be non-negative")
    path_bytes = os.fspath(filepath)
    if isinstance(path_bytes, str):
        path_bytes = path_bytes.encode("utf-8")

    cap = max(outlen, 64) if outlen <= _DEFAULT_OUT_BUFFER_CAP else outlen
    out_buf = ctypes.create_string_buffer(cap)
    written = ctypes.c_size_t(0)

    rc = _LIB.hash_digest_file(
        alg.encode("utf-8"),
        path_bytes,
        out_buf,
        cap,
        outlen,
        ctypes.byref(written),
    )
    _check_rc(rc)
    return out_buf.raw[: written.value]


class Hasher:
    """Reusable EVP hash context wrapper avoiding repeated EVP_MD_fetch calls."""

    __slots__ = (
        "_alg",
        "_alg_bytes",
        "_ctx",
        "_out_buf",
        "_out_cap",
        "_written",
        "_written_ref",
        "_closed",
    )

    def __init__(self, alg: str) -> None:
        self._alg = alg
        self._alg_bytes = alg.encode("utf-8")
        ctx = _LIB.hash_ctx_new(self._alg_bytes)
        if not ctx:
            raise HashError(HASH_ERR_UNKNOWN_ALG, f"Unsupported or invalid algorithm: {alg}")
        self._ctx = ctx
        self._out_cap = 128
        self._out_buf = ctypes.create_string_buffer(self._out_cap)
        self._written = ctypes.c_size_t(0)
        self._written_ref = ctypes.byref(self._written)
        self._closed = False

    def _ensure_open(self) -> None:
        if self._closed or not self._ctx:
            raise RuntimeError("Hasher context is already closed")

    def update(self, data: BufferLike) -> "Hasher":
        self._ensure_open()
        if isinstance(data, bytes):
            rc = _LIB.hash_ctx_update(self._ctx, data, len(data))
        else:
            raw, data_len = _to_bytes_arg(data)
            rc = _LIB.hash_ctx_update(self._ctx, raw, data_len)
        if rc != HASH_OK:
            _check_rc(rc)
        return self

    def digest(self, outlen: int = 0) -> bytes:
        """Finalize and return the digest, automatically resetting the context for reuse."""
        self._ensure_open()
        if outlen < 0:
            raise ValueError("outlen must be non-negative")
        if outlen > self._out_cap:
            self._out_cap = outlen
            self._out_buf = ctypes.create_string_buffer(self._out_cap)

        rc = _LIB.hash_ctx_final(
            self._ctx,
            self._out_buf,
            self._out_cap,
            outlen,
            self._written_ref,
        )
        if rc != HASH_OK:
            _check_rc(rc)
        return self._out_buf.raw[: self._written.value]

    def hexdigest(self, outlen: int = 0) -> str:
        return self.digest(outlen=outlen).hex()

    def reset(self) -> "Hasher":
        self._ensure_open()
        rc = _LIB.hash_ctx_reset(self._ctx)
        _check_rc(rc)
        return self

    def close(self) -> None:
        if not getattr(self, "_closed", True):
            ctx = self._ctx
            self._ctx = None
            self._closed = True
            if ctx and _LIB is not None:
                _LIB.hash_ctx_free(ctx)

    def __enter__(self) -> "Hasher":
        self._ensure_open()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass
