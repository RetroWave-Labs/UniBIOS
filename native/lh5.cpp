// SPDX-License-Identifier: GPL-2.0-or-later
#define PY_SSIZE_T_CLEAN
#include <Python.h>
#include <array>
#include <climits>
#include <cstdint>
#include <mutex>
#include <stdexcept>
#include "lzhEngine.h"

static_assert(CHAR_BIT == 8 && sizeof(short) == 2, "LH5 requires 8-bit bytes and 16-bit shorts");
namespace {
constexpr Py_ssize_t max_payload = 32 * 1024 * 1024;
std::mutex encoder_lock;

// Check the complete LH5 grammar before passing a raw BIOS stream to lzhlib.
// Its decoder relies on the archive layer for size checks and accepts implicit EOF.
class Bits {
    const unsigned char *data;
    size_t pos = 0;
    size_t length;
public:
    Bits(const unsigned char *p, size_t n) : data(p), length(n * 8) {}
    size_t remaining() const { return length - pos; }
    unsigned take(unsigned n) {
        if (n > remaining()) throw std::runtime_error("truncated LH5 stream");
        unsigned value = 0;
        while (n) {
            const unsigned avail = 8 - static_cast<unsigned>(pos & 7);
            const unsigned count = n < avail ? n : avail;
            value = (value << count) | ((data[pos / 8] >> (avail - count)) & ((1U << count) - 1));
            pos += count;
            n -= count;
        }
        return value;
    }
};

struct Tree {
    std::array<unsigned,17> count{}, first{}, offset{};
    std::array<unsigned,510> symbols{};
    unsigned item = 0;
    bool single = true;

    void fixed(unsigned symbol, unsigned limit) {
        if (symbol >= limit) throw std::runtime_error("invalid LH5 singleton");
        item = symbol;
    }
    void build(const std::array<unsigned,510>& lengths, unsigned n) {
        single = false;
        for (unsigned i = 0; i < n; ++i) if (lengths[i]) ++count[lengths[i]];
        unsigned slots = 1;
        for (unsigned depth = 1; depth <= 16; ++depth) {
            slots *= 2;
            if (count[depth] > slots) throw std::runtime_error("oversubscribed LH5 tree");
            slots -= count[depth];
            first[depth] = (first[depth-1] + count[depth-1]) * 2;
            offset[depth] = offset[depth-1] + count[depth-1];
        }
        if (slots) throw std::runtime_error("incomplete LH5 tree");
        auto next = offset;
        for (unsigned i = 0; i < n; ++i) {
            if (lengths[i]) symbols[next[lengths[i]]++] = i;
        }
    }
    unsigned read(Bits& bits) const {
        if (single) return item;
        unsigned code = 0;
        for (unsigned depth = 1; depth <= 16; ++depth) {
            code = (code << 1) | bits.take(1);
            if (code >= first[depth] && code - first[depth] < count[depth])
                return symbols[offset[depth] + code - first[depth]];
        }
        throw std::runtime_error("invalid LH5 code");
    }
};

Tree pretree(Bits& bits, unsigned width, unsigned limit, bool skip_after_three) {
    Tree tree;
    unsigned n = bits.take(width);
    if (n > limit) throw std::runtime_error("oversize LH5 table");
    if (n == 0) { tree.fixed(bits.take(width),limit); return tree; }
    std::array<unsigned,510> lengths{};
    for (unsigned i = 0; i < n;) {
        unsigned length = bits.take(3);
        if (length == 7)
            while (bits.take(1)) if (++length > 16) throw std::runtime_error("invalid LH5 code length");
        lengths[i++] = length;
        if (skip_after_three && i == 3) {
            i += bits.take(2);
            // Zero entries at the end need not be included in n.
            if (i > limit) throw std::runtime_error("invalid LH5 zero run");
        }
    }
    tree.build(lengths,n);
    return tree;
}

Tree literals(Bits& bits, const Tree& pre) {
    Tree tree;
    unsigned n = bits.take(9);
    if (n > 510) throw std::runtime_error("oversize LH5 literal table");
    if (n == 0) { tree.fixed(bits.take(9),510); return tree; }
    std::array<unsigned,510> lengths{};
    for (unsigned i = 0; i < n;) {
        unsigned c = pre.read(bits);
        if (c > 2) { lengths[i++] = c-2; continue; }
        unsigned run = c == 0 ? 1 : c == 1 ? 3 + bits.take(4) : 20 + bits.take(9);
        if (run > n-i) throw std::runtime_error("invalid LH5 literal zero run");
        i += run;
    }
    tree.build(lengths,n);
    return tree;
}

void validate(Bits& bits, size_t expected) {
    size_t produced = 0;
    while (produced < expected) {
        unsigned tokens = bits.take(16);
        if (!tokens) throw std::runtime_error("empty LH5 block");
        auto pre = pretree(bits,5,19,true);
        auto chars = literals(bits,pre);
        auto distances = pretree(bits,4,14,false);
        while (tokens--) {
            unsigned symbol = chars.read(bits);
            if (symbol < 256) ++produced;
            else {
                unsigned width = distances.read(bits);
                if (width > 1) bits.take(width-1);
                produced += symbol - 253;
            }
            if (produced > expected) throw std::runtime_error("LH5 output exceeds declared length");
        }
    }
    // One complete zero lookahead byte is present in AMI streams in the corpus.
    if (bits.remaining() > 15 || bits.take(static_cast<unsigned>(bits.remaining())) != 0)
        throw std::runtime_error("unexpected trailing LH5 data");
}

PyObject *validate_py(PyObject *, PyObject *args) {
    const char *input;
    Py_ssize_t n, expected;
    if (!PyArg_ParseTuple(args, "y#n", &input, &n, &expected)) return nullptr;
    if (n <= 0 || n > 2*max_payload + 1024 || expected <= 0 || expected > max_payload) {
        PyErr_SetString(PyExc_ValueError, "invalid LH5 buffer size");
        return nullptr;
    }
    try {
        Bits bits(reinterpret_cast<const unsigned char *>(input), static_cast<size_t>(n));
        validate(bits, static_cast<size_t>(expected));
    } catch (const std::runtime_error& e) {
        PyErr_SetString(PyExc_ValueError, e.what());
        return nullptr;
    }
    Py_RETURN_NONE;
}

PyObject *encode_py(PyObject *, PyObject *arg) {
    if (!PyBytes_Check(arg)) {
        PyErr_SetString(PyExc_TypeError, "LH5 input must be bytes");
        return nullptr;
    }
    auto n = PyBytes_GET_SIZE(arg);
    if (n <= 0 || n > max_payload) {
        PyErr_SetString(PyExc_ValueError, "invalid LH5 input length");
        return nullptr;
    }
    // Even tiny or incompressible records may grow. Check the actual output
    // space on every write and let the BIOS layout decide whether it fits.
    auto capacity = 2*n + 1024;
    PyObject *out = PyBytes_FromStringAndSize(nullptr, capacity);
    if (!out) return nullptr;
    unsigned long used = 0;
    bool ok = false;
    {
        std::lock_guard<std::mutex> lock(encoder_lock);
        make_crctable();
        ioInit(PyBytes_AS_STRING(arg), static_cast<unsigned long>(n), PyBytes_AS_STRING(out),
               static_cast<unsigned long>(capacity));
        encode();
        used = ioGetOutSizeUsed();
        ok = !unpackable && ioGetInSizeUsed() == static_cast<unsigned long>(n);
    }
    if (!ok || !used || used > static_cast<unsigned long>(capacity)) {
        Py_DECREF(out);
        PyErr_SetString(PyExc_ValueError, "LH5 encoding exceeded its buffer");
        return nullptr;
    }
    if (_PyBytes_Resize(&out, static_cast<Py_ssize_t>(used)) < 0) return nullptr;
    return out;
}

PyMethodDef methods[] = {
    {"encode", encode_py, METH_O, "Encode a raw Award-compatible LH5 stream."},
    {"validate", validate_py, METH_VARARGS, "Validate a raw LH5 stream against its expanded size."},
    {nullptr, nullptr, 0, nullptr}
};
PyModuleDef module = {PyModuleDef_HEAD_INIT, "_lh5", nullptr, -1, methods};
}
PyMODINIT_FUNC PyInit__lh5(void) { return PyModule_Create(&module); }
