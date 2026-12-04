# Built for linux/amd64 as a single-platform manifest by scripts/confidential-up.sh.
# For production, pin the base
# image by digest so rebuilds are reproducible and the PCR17 stays stable.
FROM public.ecr.aws/docker/library/python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    AWS_EC2_METADATA_DISABLED=true

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-compile -r requirements.txt

COPY attestation.py app.py ./

# Numeric non-root user lets the Cedar policy pin runAsNonRoot/runAsUser.
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["python3", "/app/app.py"]
