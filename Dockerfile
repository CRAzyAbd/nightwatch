# The rules proxy, WordPress probe and ML proxy share one wheel set.
FROM python:3.12-alpine@sha256:3ed2b2d6f92e4b4fce1ae0ea0e6759f05799626387ec288962e947565ab7d3dc AS base
WORKDIR /app

FROM base AS wheels
COPY requirements-runtime.lock .
RUN python -m pip install --require-hashes --no-cache-dir --only-binary=:all: --target /packages -r requirements-runtime.lock \
    && PYTHONPATH=/packages python -m pip check

FROM base AS runtime
LABEL io.nightwatch.profile=rules
ENV PYTHONDONTWRITEBYTECODE=1 ML_ENABLED=false
RUN apk upgrade --no-cache && python -m pip uninstall -y pip && addgroup -g 1000 nightwatch \
    && adduser -D -H -u 1000 -G nightwatch nightwatch
COPY --from=wheels /packages/ /usr/local/lib/python3.12/site-packages/
COPY --from=wheels /packages/bin/gunicorn /usr/local/bin/gunicorn
COPY app.py ./
COPY api/*.py api/
COPY core/*.py core/
COPY storage/*.py storage/
COPY dashboard/index.html dashboard/
COPY ml/drift_detector.py ml/
COPY ml/saved_models/feature_names.json ml/saved_models/training_report.json ml/saved_models/
COPY scripts/serve.py scripts/
# Keep allowlisted code readable by UID 1000 even from a private checkout.
RUN chmod -R a+rX /app && chmod -R go-w /app
USER 1000:1000
EXPOSE 8000
CMD ["python", "-m", "scripts.serve"]

FROM runtime AS probe
USER root
COPY benchmark/wordpress*.py benchmark/wordpress-sql-challenger.json benchmark/__init__.py benchmark/
RUN chmod 755 benchmark && chmod 644 benchmark/*.py
USER 1000:1000
RUN python -c 'import benchmark.wordpress_shadow, benchmark.wordpress_concurrent, benchmark.wordpress_compare'

FROM runtime AS release


# The serving process reads bounded numeric trees and never imports native training libraries.
FROM runtime AS full
LABEL io.nightwatch.profile=full
ENV ML_ENABLED=true ML_BACKEND=portable WEB_CONCURRENCY=1 DATABASE_URL=sqlite:////data/nightwatch.db
USER root
COPY ml/__init__.py ml/portable.py ml/voting.py ml/
RUN mkdir /bundle /data && chown 1000:1000 /bundle /data && chmod -R a+rX /app && chmod -R go-w /app
USER 1000:1000
