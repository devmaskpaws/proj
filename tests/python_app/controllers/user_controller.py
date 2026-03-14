from utils.file_utils import read_user_file
from db.repository import get_user_by_id


def get_user_profile(user_id: str):
    user = get_user_by_id(user_id)
    avatar = read_user_file(user.get("avatar_file", "default.png"))
    return {
        "user_id": user_id,
        "email": user.get("email"),
        "avatar": avatar,
    }
