"""The keys measured by signature and the required TLS scheme codepoints."""
SIGNATURES = {
    "ecdsa-p256": ("Ecdsa(CurveId::P256)", 0x0403),
    "ecdsa-p384": ("Ecdsa(CurveId::P384)", 0x0503),
    **{f"rsa{bits}": ("Rsa", 0x0804) for bits in (2048, 3072, 4096)},
    **{f"mldsa{size}": (f"MlDsa(ParameterSet::MlDsa{size})", scheme)
       for size, scheme in [(44, 0x0904), (65, 0x0905), (87, 0x0906)]},
}
