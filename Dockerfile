FROM python:3.12-slim AS build
WORKDIR /src
COPY pyproject.toml LICENSE ./
COPY mcp_sec_coscientist ./mcp_sec_coscientist
RUN python -m pip wheel --no-deps -w /wheels .

FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1
COPY --from=build /wheels /wheels
RUN python -m pip install --no-index --no-cache-dir --no-deps /wheels/*.whl && useradd --uid 10001 --create-home scorer
USER 10001
WORKDIR /home/scorer
CMD ["python", "-m", "mcp_sec_coscientist", "doctor"]
