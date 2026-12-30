# Cipher Audit Platform (CAP)

Cipher Audit Platform (CAP) provides a set of functionality for evaluating block cipher implementations in C, to **quantify their resilience against Differential Fault Analysis Attacks**, and also to **check for zeroization** of sensitive key material after their effective use. 

Block cipher algorithms have to be specified in Cipher Specification Language (CSL). Some resources to get started writing Cipher Specifications:
- [docs/Readme.md](docs/Readme.md) contains a quick start tutorial on writing cipher specifications in CSL.
- [specifications/AES\_128.csl](specifications/AES_128.csl) contains the specification of AES-128 Block cipher in CSL. Note that the Key Expansion is not yet implemented.
- [cap/cipherspec.py](cap/cipherspec.py) contains the complete grammar of Cipher Specification Language.

## Installation and Usage
We recommend using [uv](https://docs.astral.sh/uv/) to run CAP as follows:
```sh
uv run main.py <csl-file>
```

- For more information about the various implemented and planned features, please see [docs/Manual.pdf](docs/Manual.pdf).
- To report any issues or feedback, please use [this form](https://forms.gle/49mwp8ByD52hCmncA).
