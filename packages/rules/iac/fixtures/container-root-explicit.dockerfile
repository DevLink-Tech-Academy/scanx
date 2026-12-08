FROM python:3.12-slim
RUN pip install flask
USER root # expect-finding: iac.container-root
CMD ["flask", "run"]
