from setuptools import setup, find_packages

with open("README.md", "r", encoding="utf-8") as f:
    long_description = f.read()

with open("requirements.txt", "r", encoding="utf-8") as f:
    requirements = [line.strip() for line in f if line.strip() and not line.startswith("#")]

setup(
    name="vortex-crypt",
    version="1.0.0",
    author="Harshith",
    description=(
        "VORTEX: Variable-Output Recursive Transformation Encryption eXtended — "
        "A post-quantum, multi-assumption hybrid encryption framework with PFS, "
        "integrity, authentication, and confidentiality across multiple use cases."
    ),
    long_description=long_description,
    long_description_content_type="text/markdown",
    packages=find_packages(exclude=["tests*", "benchmarks*", "examples*", "docs*"]),
    python_requires=">=3.10",
    install_requires=requirements,
    extras_require={
        "dev": [
            "pytest>=7.4.0",
            "pytest-cov>=4.1.0",
            "pytest-benchmark>=4.0.0",
            "black>=23.0.0",
            "mypy>=1.5.0",
        ],
        "bench": [
            "pytest-benchmark>=4.0.0",
            "matplotlib>=3.7.0",
            "tabulate>=0.9.0",
        ],
    },
    classifiers=[
        "Development Status :: 3 - Alpha",
        "Intended Audience :: Developers",
        "Intended Audience :: Science/Research",
        "Topic :: Security :: Cryptography",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Operating System :: OS Independent",
    ],
    keywords=[
        "cryptography",
        "post-quantum",
        "encryption",
        "ML-KEM",
        "BIKE",
        "lattice",
        "code-based",
        "PFS",
        "symmetric-encryption",
        "authenticated-encryption",
    ],
    entry_points={
        "console_scripts": [
            "vortex=vortex.cli:main",
        ],
    },
    project_urls={
        "Documentation": "https://github.com/harshith/vortex/docs",
        "Source": "https://github.com/harshith/vortex",
        "Bug Reports": "https://github.com/harshith/vortex/issues",
    },
)