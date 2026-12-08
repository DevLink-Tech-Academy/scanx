from flask import request


def login(users):
    return users.find_one(request.get_json())  # expect-finding: py.nosql-injection covers: PyMongo


def login_fields(users):
    body = request.json
    return users.find_one({"user": body["user"], "pass": body["pass"]})  # expect-finding: py.nosql-injection


# Hardened: query-string values are strings (cannot become operators).
def by_name(users):
    return users.find_one({"name": request.args.get("name")})

# Depth phase 1: Motor (AsyncIOMotorCollection) awaited queries.
async def motor_login(db):
    return await db.users.find_one(request.get_json())  # expect-finding: py.nosql-injection covers: Motor


async def motor_list(collection):
    body = request.json
    return await collection.find(body).to_list(length=100)  # expect-finding: py.nosql-injection covers: Motor


# Hardened: scalar values coerced to str.
async def motor_safe(db):
    body = request.get_json()
    return await db.users.find_one({"user": str(body["user"])})


# Depth phase 1: MongoEngine __raw__ / keyword expansion.
def mongoengine_raw(User):
    return User.objects(__raw__=request.get_json())  # expect-finding: py.nosql-injection covers: MongoEngine


def mongoengine_kwargs(User):
    body = request.json
    return User.objects(**body)  # expect-finding: py.nosql-injection covers: MongoEngine


# Hardened: fixed field with a coerced value.
def mongoengine_safe(User):
    body = request.get_json()
    return User.objects(name=str(body["name"]))
