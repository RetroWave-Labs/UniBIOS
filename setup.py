import os

from setuptools import Extension, setup

engine = "vendor/awdbedit/lzhEngine"
sources = [f"{engine}/{name}.cpp" for name in ("encode", "huf", "io", "maketree")]
setup(
    ext_modules=[
        Extension(
            "unibios._lh5",
            sources=["native/lh5.cpp", *sources],
            include_dirs=[engine],
            depends=[f"{engine}/lzhEngine.h", "vendor/awdbedit/types.h"],
            language="c++",
            extra_compile_args=["/std:c++17"] if os.name == "nt" else ["-std=c++17"],
        )
    ]
)
