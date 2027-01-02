FROM python:3.11-slim-trixie@sha256:460ebf263e489b10d56154d7e3f4380623a3dbbb28c1c71d49a0a9766864801d
RUN mkdir /run/vibesec && chown 1000:1000 /run/vibesec
COPY broker.py /broker.py
USER 1000:1000
HEALTHCHECK --interval=3s --timeout=2s --retries=8 CMD ["python3", "-I", "-B", "/broker.py", "health"]
ENTRYPOINT ["python3", "-I", "-B", "/broker.py"]
