# Dependency risk register

## Pillow CVE-2026-137940

- **Affected dependency:** Pillow 13.0.0, installed transitively by ReportLab.
- **Advisory:** `CVE-2026-137940`.
- **Affected functionality:** Pillow `ImageMath` integer divide/modulo operations can raise a hardware divide exception for a crafted signed 32-bit image value and divisor. The advisory's reported trigger requires an application to invoke the affected ImageMath operation on attacker-controlled image data.
- **Current AEGIS use:** AEGIS uses ReportLab to generate text-based forensic PDFs. The application does not import or invoke `PIL.ImageMath`, does not perform TIFF image processing, and does not use Pillow as an evidence-image parser. Evidence bytes remain in the encrypted evidence vault and are not passed to ImageMath.
- **Mitigations:** Do not add image/TIFF processing or ImageMath calls without a separate security review. Treat evidence files as untrusted. Keep this advisory visible in the SBOM and revisit it on every dependency update.
- **CI exception:** The dependency audit temporarily ignores only `CVE-2026-137940`; all other findings remain blocking. This is a scoped risk acceptance, not a claim that the dependency is patched.
- **Exit condition:** Remove the ignore as soon as an upstream Pillow release containing the fix is available and verified. Confirm the fixed version with the upstream advisory/release notes and rerun the complete dependency audit.
- **Status:** Open, mitigated by non-use of the affected functionality, awaiting upstream fixed release.
- **Review owner:** TrinTech AEGIS administrator.
- **Review date:** 2026-12-25.

This exception does not make AEGIS production-ready. It must be included in release review and independently assessed before deployment.
