# note tí 
import ctypes
import os
import sys

from ctypes import (
    CDLL,
    POINTER,
    Structure,
    c_char_p,
    c_int,
    c_size_t,
    c_ubyte,
)
# có thể viết hàm main để chạy cli
# dùng ldd check file dll phụ thuộc cái gì -> mai mốt đóng gói thì nhét cùng vào vì nó k phụ thuuộc,
#  windown option thì ok nma specific phải bắt buộc nhét vào
# 

# ============================================================
# 1. LOAD THE WINDOWS DLL
# ============================================================

DLL_PATH = os.path.abspath("hashtoolgcc.dll")

if not os.path.isfile(DLL_PATH):
    raise FileNotFoundError(f"DLL not found: {DLL_PATH}")

# Dependency DLLs must be discoverable through the DLL search path.
DLL_DIRS = [
    os.path.dirname(DLL_PATH),
    r"D:\cryptolib2026\openssl4.1\bin"
]

# Keep all handles alive while dependent DLLs are in use.
dll_directory_handles = [
    os.add_dll_directory(directory)
    for directory in DLL_DIRS
]

# Load the main DLL.
hashtool = ctypes.CDLL(DLL_PATH)

# ============================================================
# 2. DECLARE THE C API FUNCTION SIGNATURES
# ============================================================
#
# C API:
#
# int nt_digest(
#     const char* algorithm,
#     const unsigned char* data,
#     size_t data_len,
#     unsigned char* out,
#     size_t* out_len
# );
#
# int nt_digest_file(
#     const char* algorithm,
#     const char* filename,
#     unsigned char* out,
#     size_t* out_len
# );
#
# const char* nt_openssl_version();
#
# ============================================================


# ------------------------------------------------------------
# 2.1 nt_digest()
# ------------------------------------------------------------

hashtool.nt_digest.argtypes = [
    c_char_p,
    POINTER(c_ubyte),
    c_size_t,
    POINTER(c_ubyte),
    POINTER(c_size_t),
]

hashtool.nt_digest.restype = c_int


# ------------------------------------------------------------
# 2.2 nt_digest_file()
# ------------------------------------------------------------

hashtool.nt_digest_file.argtypes = [
    c_char_p,
    c_char_p,
    POINTER(c_ubyte),
    POINTER(c_size_t),
]

hashtool.nt_digest_file.restype = c_int


# ------------------------------------------------------------
# 2.3 nt_openssl_version()
# ------------------------------------------------------------

hashtool.nt_openssl_version.argtypes = []

hashtool.nt_openssl_version.restype = c_char_p


# ============================================================
# 3. PYTHON WRAPPER: HASH MEMORY
# ============================================================

def hash_memory(
    algorithm: str,
    message: bytes,
    output_length: int = 32,
) -> bytes:
    """
    Hash an in-memory message using the native DLL.

    For fixed-length algorithms, output_length is ignored
    by the C implementation and the actual digest length
    is returned through the out_len pointer.

    For SHAKE algorithms, output_length specifies the
    requested digest size.
    """

    if not isinstance(message, bytes):
        raise TypeError("message must be bytes")

    if not 1 <= output_length <= 4096:
        raise ValueError("output_length must be between 1 and 4096")

    algorithm_bytes = algorithm.encode("ascii")

    # Input buffer
    input_buffer = (
        (c_ubyte * len(message)).from_buffer_copy(message)
        if message
        else (c_ubyte * 1)(0)
    )

    # Output buffer
    output_buffer = (c_ubyte * 4096)()

    # C size_t variable
    actual_length = c_size_t(output_length)

    result = hashtool.nt_digest(
        algorithm_bytes,
        input_buffer,
        len(message),
        output_buffer,
        ctypes.byref(actual_length),
    )

    if result != 1:
        raise RuntimeError(
            f"nt_digest() failed for algorithm {algorithm}"
        )

    return bytes(output_buffer[:actual_length.value])


# ============================================================
# 4. PYTHON WRAPPER: HASH FILE
# ============================================================

def hash_file(
    algorithm: str,
    filename: str,
    output_length: int = 32,
) -> bytes:
    """
    Hash a file using the native DLL.

    The C implementation reads the file incrementally.
    """

    if not 1 <= output_length <= 4096:
        raise ValueError("output_length must be between 1 and 4096")

    filename = os.path.abspath(filename)

    if not os.path.isfile(filename):
        raise FileNotFoundError(filename)

    algorithm_bytes = algorithm.encode("ascii")
    filename_bytes = os.fsencode(filename)

    output_buffer = (c_ubyte * 4096)()
    actual_length = c_size_t(output_length)

    result = hashtool.nt_digest_file(
        algorithm_bytes,
        filename_bytes,
        output_buffer,
        ctypes.byref(actual_length),
    )

    if result != 1:
        raise RuntimeError(
            f"nt_digest_file() failed for {filename}"
        )

    return bytes(output_buffer[:actual_length.value])


# ============================================================
# 5. HELPER: PRINT HEX DIGEST
# ============================================================

def print_digest(label: str, digest: bytes):
    print(f"{label}: {digest.hex()}")


# ============================================================
# 6. DEMONSTRATION
# ============================================================
def main():
 
    import argparse
 
    parser = argparse.ArgumentParser(
        description="Python ctypes + hashtool.dll"
    )
 
    parser.add_argument(
        "-a", "--algorithm",
        default=None,
        help="Hash algorithm: SHA256, SHA512, SHAKE128, SHAKE256"
    )
 
    parser.add_argument(
        "-m", "--message",
        default=None,
        help="Message to hash"
    )
 
    parser.add_argument(
        "-f", "--file",
        default=None,
        help="File to hash"
    )
 
    parser.add_argument(
        "-l", "--length",
        type=int,
        default=32,
        help="Digest output length in bytes (default: 32)"
    )
 
    parser.add_argument(
        "-v", "--version",
        action="store_true",
        help="Display OpenSSL version"
    )
 
    parser.add_argument(
        "-d", "--demo",
        action="store_true",
        help="Run all demonstration examples"
    )
 
    args = parser.parse_args()
 
    print("=" * 65)
    print("Python ctypes + hashtool.dll")
    print("=" * 65)
 
    # --------------------------------------------------------
    # OpenSSL version
    # --------------------------------------------------------
 
    if args.version or (
        args.algorithm is None
        and args.message is None
        and args.file is None
    ):
 
        version = hashtool.nt_openssl_version().decode("utf-8")
        print(f"OpenSSL version: {version}")
 
    # --------------------------------------------------------
    # Demonstration mode (default)
    # --------------------------------------------------------
 
    if args.demo or (
        args.algorithm is None
        and args.message is None
        and args.file is None
        and not args.version
    ):
 
        message = b"Hello World"
 
        print("\n[1] Memory hashing")
        print(f"Message: {message!r}")
 
        for algorithm in ["SHA256", "SHA512"]:
            digest = hash_memory(algorithm, message)
            print_digest(algorithm, digest)
 
        print("\n[2] Extendable Output Functions")
 
        for algorithm in ["SHAKE128", "SHAKE256"]:
            digest = hash_memory(
                algorithm,
                message,
                output_length=64,
            )
            print_digest(f"{algorithm} (64 bytes)", digest)
 
        print("\n[3] File hashing")
 
        test_file = "test_input.txt"
 
        with open(test_file, "wb") as f:
            f.write(b"Hashing a file using OpenSSL DLL.\n")
            f.write(b"Python ctypes calls native C functions.\n")
 
        for algorithm in ["SHA256", "SHA512"]:
            digest = hash_file(algorithm, test_file)
            print_digest(f"{algorithm} file", digest)
 
        digest = hash_file(
            "SHAKE256",
            test_file,
            output_length=64,
        )
 
        print_digest("SHAKE256 file (64 bytes)", digest)
 
        print("\nAll operations completed.")
        return
 
    # --------------------------------------------------------
    # Validate CLI arguments
    # --------------------------------------------------------
 
    if not args.algorithm:
        parser.error("--algorithm is required for individual hashing")
 
    if (args.message is None) == (args.file is None):
        parser.error("Specify exactly one of --message or --file")
 
    if not 1 <= args.length <= 4096:
        parser.error("--length must be between 1 and 4096")
 
    # --------------------------------------------------------
    # Individual hashing operation
    # --------------------------------------------------------
 
    print(f"\nAlgorithm: {args.algorithm}")
 
    if args.message is not None:
 
        message = args.message.encode("utf-8")
 
        print(f"Message: {args.message!r}")
 
        digest = hash_memory(
            args.algorithm,
            message,
            output_length=args.length,
        )
 
    else:
 
        print(f"File: {args.file}")
 
        digest = hash_file(
            args.algorithm,
            args.file,
            output_length=args.length,
        )
 
    print_digest(args.algorithm, digest)
 
    print("\nOperation completed.")
 

if __name__ == "__main__":
    main()
