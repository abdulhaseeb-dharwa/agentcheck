# FastAPI example

The same server as the axum example, in FastAPI, with the `agentvetted`
Python package (see `bindings/python`).

```sh
pip install maturin uvicorn; (cd ../../bindings/python && maturin develop --release --extras test)
uvicorn app:app --port 8000              # server on 127.0.0.1:8000
python call.py                           # signed call: 200 and the verdict
python call.py http://127.0.0.1:3000/rooms   # the axum example, same agent
pytest                                   # end to end, in process
```
