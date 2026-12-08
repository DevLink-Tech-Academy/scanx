from flask import request


def run(schema):
    return schema.execute("{ user(id: \"" + request.args.get("id") + "\") { name } }")  # expect-finding: py.graphql-injection covers: graphene


def run_core(schema):
    from graphql import graphql_sync
    return graphql_sync(schema, "{ user(id: \"" + request.args.get("id") + "\") { name } }")  # expect-finding: py.graphql-injection covers: graphql-core


# Hardened: fixed document with variables.
def run_safe(schema):
    return schema.execute("query($id: ID!) { user(id: $id) { name } }", variable_values={"id": request.args.get("id")})

# Depth phase 1: Strawberry schema.execute_sync / await schema.execute.
def run_strawberry_sync(schema):
    return schema.execute_sync("{ user(id: \"" + request.args.get("id") + "\") { name } }")  # expect-finding: py.graphql-injection covers: Strawberry


async def run_strawberry_async(schema):
    doc = "{ user(id: \"" + request.args.get("id") + "\") { name } }"
    return await schema.execute(doc)  # expect-finding: py.graphql-injection covers: Strawberry


# Hardened: fixed document with variables.
async def run_strawberry_safe(schema):
    q = "query($id: ID!) { user(id: $id) { name } }"
    schema.execute_sync(q, variable_values={"id": request.args.get("id")})
    return await schema.execute(q, variable_values={"id": request.args.get("id")})
