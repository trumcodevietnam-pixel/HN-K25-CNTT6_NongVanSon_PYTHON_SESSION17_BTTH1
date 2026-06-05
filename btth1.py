"""
(1) PHÂN TÍCH VÀ THIẾT KẾ GIẢI PHÁP (PERFORMANCE & STRING TRANSLATION DESIGN)

- Bản chất của `str.maketrans()` và `str.translate()`:
  + `str.maketrans(x, y, z)` tạo ra một bảng băm ánh xạ (Dictionary mapping) 
    dưới dạng mã Unicode (ASCII). Trong bài toán này, ta dùng tham số thứ 3 (z) 
    để chỉ định các ký tự rác cần xóa bỏ hoàn toàn: `str.maketrans("", "", "!@#$")`.
  + `str.translate(mapping_table)` nhận bảng ánh xạ này và thực thi việc thay thế/xóa 
    ở tầng C (C-level) của mã nguồn Python.
- Tại sao tốc độ cao hơn vòng lặp `for` thông thường?
  + Vòng lặp `for` hoặc phương thức `.replace()` thủ công sẽ phải duyệt qua chuỗi 
    nhiều lần (mỗi ký tự rác là một lần duyệt), liên tục tạo ra các chuỗi tạm thời 
    mới trong bộ nhớ (do String là Immutable).
  + `translate()` chỉ duyệt chuỗi đúng 1 LẦN DUY NHẤT (Single-pass) và xử lý băm ký tự 
    trực tiếp trên bộ đệm bộ nhớ RAM, giúp tối ưu hiệu năng tối đa khi hệ thống phải 
    gánh hàng triệu dòng nhật ký (Log dữ liệu lớn) đổ về trong tích tắc.
"""

raw_logs = []
processed_logs = []

def clean_and_load_logs():
    """
    Chức năng 1: Nhập chuỗi log thô, dùng maketrans/translate xóa ký tự rác,
    tách chuỗi bằng dấu chấm phẩy và lưu vào danh sách toàn cục raw_logs.
    """
    print("\n--- NẠP DỮ LIỆU LOG ---")
    user_input = input("Nhập chuỗi log thô (cách nhau bởi dấu ;): ")
    
    if not user_input.strip():
        print("Dữ liệu nhập vào trống!")
        return

    # Định nghĩa các ký tự đặc biệt cần loại bỏ hoàn toàn
    garbage_chars = "!@#$"
    # Tạo bảng ánh xạ: tham số 1 và 2 để trống, tham số 3 là các ký tự cần xóa
    mapping_table = str.maketrans("", "", garbage_chars)
    
    # Làm sạch toàn bộ chuỗi ở tốc độ cao
    cleaned_input = user_input.translate(mapping_table)
    
    # Tách chuỗi thành danh sách các log dựa trên dấu chấm phẩy và xóa khoảng trắng thừa
    global raw_logs
    raw_logs = [log.strip() for log in cleaned_input.split(";") if log.strip()]
    
    print(f"Đã làm sạch và lưu {len(raw_logs)} dòng log vào hệ thống.")


def filter_high_alerts():
    """
    Chức năng 2: Sử dụng List Comprehension lọc ra các log chứa từ khóa 
    'ERROR' hoặc 'CRITICAL' (không phân biệt hoa thường).
    """
    print("\n--- LỌC CẢNH BÁO ---")
    if not raw_logs:
        print("Chưa có dữ liệu log, vui lòng thực hiện chức năng 1.")
        return

    global processed_logs
    # BẮT BUỘC: Sử dụng kỹ thuật List Comprehension tối ưu để lọc phần tử
    processed_logs = [
        log for log in raw_logs 
        if "ERROR" in log.upper() or "CRITICAL" in log.upper()
    ]
    
    total_alerts = len(processed_logs)
    if total_alerts == 0:
        print("Không tìm thấy cảnh báo nguy hiểm nào (ERROR/CRITICAL).")
    else:
        print(f"Tìm thấy {total_alerts} cảnh báo nguy hiểm:")
        for log in processed_logs:
            print(f"- {log}")


def mask_ip_addresses():
    """
    Chức năng 3: Định vị địa chỉ IP trong log và che giấu 2 dải số cuối (Masking).
    Return: Danh sách các log đã được mã hóa an toàn.
    """
    print("\n--- MÃ HÓA IP ---")
    if not processed_logs:
        print("Chưa có dữ liệu log nguy hiểm, vui lòng thực hiện chức năng 2.")
        return []

    masked_report = []
    
    for log in processed_logs:
        words = log.split()
        is_ip_found = False
        
        for index, word in enumerate(words):
            # Nhận diện địa chỉ IP: Chứa 3 dấu chấm và phân tách thành 4 cụm số
            if word.count(".") == 3:
                ip_parts = word.split(".")
                # Đảm bảo các cụm đều là ký số (Phòng trường hợp dấu chấm văn bản)
                if len(ip_parts) == 4 and all(part.isdigit() for part in ip_parts):
                    # Mã hóa 2 dải số cuối thành dấu sao
                    ip_parts[2] = "*"
                    ip_parts[3] = "*"
                    # Ghép lại thành IP mới dạng 192.168.*.*
                    words[index] = ".".join(ip_parts)
                    is_ip_found = True
                    
        # Hợp nhất các từ lại thành dòng log hoàn chỉnh
        masked_log = " ".join(words)
        masked_report.append(masked_log)
        
    # Hiển thị báo cáo kết quả ra màn hình terminal
    print("Báo cáo log an toàn:")
    for idx, log in enumerate(masked_report, 1):
        print(f"{idx}. {log}")
        
    return masked_report

def main():
    """Hàm main điều hướng menu console tương tác tuần hoàn."""
    while True:
        print("\n============= SECURITY LOG ANALYZER =============")
        print("1. Nhập và làm sạch dữ liệu Log thô")
        print("2. Lọc các Log cảnh báo mức độ cao (ERROR/CRITICAL)")
        print("3. Mã hóa địa chỉ IP (Masking)")
        print("4. Đóng hệ thống")
        print("=================================================")
        
        choice = input("Chọn chức năng (1-4): ").strip()
        
        if choice == "1":
            clean_and_load_logs()
        elif choice == "2":
            filter_high_alerts()
        elif choice == "3":
            mask_ip_addresses()
        elif choice == "4":
            print("\nĐang đóng hệ thống phân tích... Tạm biệt!")
            break
        else:
            print("\nLựa chọn không hợp lệ, vui lòng nhập số từ 1-4!")

main()