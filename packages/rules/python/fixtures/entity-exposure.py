# scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.idor-candidate, *.session-fixation, *.user-enumeration (adjudicates only entity-exposure)
from django.forms.models import model_to_dict
from django.http import JsonResponse
from rest_framework import serializers


def profile(request, pk):
    return JsonResponse(model_to_dict(User.objects.get(pk=pk)))  # expect-finding: py.entity-exposure covers: Django


class UserSerializer(serializers.ModelSerializer):
    class Meta:
        model = User
        fields = "__all__"  # expect-finding: py.entity-exposure expect-finding: py.mass-assignment covers: Django REST framework


# Hardened: an explicit field list.
class PublicUserSerializer(serializers.ModelSerializer):
    class Meta:
        model = User
        fields = ["id", "username"]


# Depth phase 3: a FastAPI route returning an ORM object with no response_model.
from fastapi import APIRouter, Depends, FastAPI

app = FastAPI()
router = APIRouter()


@app.get("/users/{user_id}")  # expect-finding: py.entity-exposure covers: FastAPI
def read_user(user_id: int, db=Depends(get_db)):
    return db.query(User).filter(User.id == user_id).first()


@router.get("/users")  # expect-finding: py.entity-exposure covers: FastAPI
async def list_users(db=Depends(get_db)):
    return db.query(User).all()


# Hardened: a response_model, a return annotation, and a DTO built from the row.
@app.get("/public/{user_id}", response_model=UserOut)
def read_user_model(user_id: int, db=Depends(get_db)):
    return db.query(User).filter(User.id == user_id).first()


@app.get("/typed/{user_id}")
def read_user_typed(user_id: int, db=Depends(get_db)) -> UserOut:
    return db.query(User).filter(User.id == user_id).first()


@app.get("/dto/{user_id}")
def read_user_dto(user_id: int, db=Depends(get_db)):
    user = db.query(User).filter(User.id == user_id).first()
    return {"id": user.id, "name": user.name}
