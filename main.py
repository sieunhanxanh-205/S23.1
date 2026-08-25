"""
Vị trí code gây lỗi:
    + Dòng code payload = jwt.get_unverified_claims(token) trong hàm get_current_user() và việc thiếu đoạn mã kiểm tra trạng thái is_active của người dùng.
Nguyên nhân không an toàn:
    + Hàm jwt.get_unverified_claims() chỉ giải mã chuỗi base64 của JWT để lấy dữ liệu mà không xác thực chữ ký (signature) và không kiểm tra thời gian hết hạn (exp).
    + Kẻ tấn công có thể chỉnh sửa payload (như đổi sub sang tài khoản khác) hoặc tiếp tục sử dụng token đã hết hạn mà hệ thống vẫn chấp nhận.
Test Case Token hợp lệ
Kết quả hiện tại 200 OK
Kết quả mong đợi 200 OK

Test Case Token hết hạn
Kết quả hiện tại 200 OK
Kết quả mong đợi 401 Unauthorized

Test Case Tài khoản bị khóa
Kết quả hiện tại 200 OK
Kết quả mong đợi 403 Forbidden
"""
from jose import JWTError, jwt


def get_current_user(token: str = Depends(oauth2_scheme)):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid token: missing sub",
            )
    except JWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Could not validate credentials",
        )

    user = USERS.get(username)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found",
        )

    if not user.get("is_active", True):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Inactive user",
        )

    return user