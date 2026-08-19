from setuptools import setup, find_packages

setup(
    name="solsentry",
    version="0.1.0",
    description="Fast heuristic pattern scanner for Solidity smart contracts",
    packages=find_packages(),
    python_requires=">=3.8",
    entry_points={
        "console_scripts": [
            "solsentry=solsentry.cli:main",
        ],
    },
)
