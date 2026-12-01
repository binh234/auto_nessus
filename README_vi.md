# Auto Nessus

Bộ công cụ CLI viết bằng Python sử dụng `pytenable` và `nessus-file-reader` để tự động hóa việc quét lỗ hổng với Nessus, tải báo cáo HTML và tổng hợp kết quả quét thành báo cáo Excel nhiều trang tính (sheet).

## Tính năng

- **Tự động quét hàng loạt (`auto_nessus.py`)**: Tạo và chạy các bản quét Nessus từ danh sách CSV hoặc Excel (`.xlsx`), hỗ trợ giới hạn số lượng quét đồng thời và tự động tải báo cáo HTML.
- **Tổng hợp báo cáo lỗ hổng (`aggregator.py`)**: Xuất các bản quét `.nessus` đã hoàn thành từ một thư mục trên Nessus và tổng hợp thành tệp Excel (`.xlsx`) gắn dấu thời gian gồm thông tin quét, thống kê mức độ nghiêm trọng theo từng máy chủ và danh sách lỗ hổng đã loại bỏ trùng lặp kèm liên kết tới plugin của Tenable.
- **Tải báo cáo hàng loạt (`download.py`)**: Tải báo cáo HTML cho tất cả các bản quét đã hoàn thành trong một thư mục Nessus có sẵn.
- **Tắt tự động cập nhật (`disable_update.py`)**: Tắt tính năng cập nhật phần mềm của Nessus thông qua API.

## Yêu cầu hệ thống

- Python 3.8+
- Quyền truy cập vào máy chủ Nessus với cặp khóa API (`ACCESS_KEY` và `SECRET_KEY`)
- Một mẫu báo cáo tùy chỉnh (custom report template) tên là **`Vulnerability Operations`** trên Nessus (bắt buộc khi xuất báo cáo HTML qua `auto_nessus.py` hoặc `download.py`)

## Cài đặt

```bash
git clone https://github.com/binh234/auto_nessus
cd auto_nessus
pip install -r requirements.txt
```

## Cấu hình

Truy cập [API keys](https://localhost:8834/#/settings/my-account/api-keys) để tạo cặp khóa xác thực API Nessus. Tạo tệp `.env` với thông tin xác thực API Nessus của bạn:

```env
ACCESS_KEY=your_nessus_access_key
SECRET_KEY=your_nessus_secret_key
NESSUS_URL=https://127.0.0.1:8834
```

`NESSUS_URL` là tùy chọn và sẽ mặc định là `https://127.0.0.1:8834` nếu không được khai báo.

## Hướng dẫn sử dụng

### 1. Chạy quét tự động (`auto_nessus.py`)

Chuẩn bị một tệp `.csv` hoặc `.xlsx` chứa danh sách mục tiêu và thông tin đăng nhập. Tên cột không phân biệt chữ hoa/thường.

**Các cột được hỗ trợ:**

- `Name`: Tên của tài sản/hệ thống
- `IP`: Mục tiêu theo bất kỳ định dạng nào được Nessus hỗ trợ, có thể kèm hậu tố `:port` (ví dụ: `192.168.1.1:2222` cho SSH/HTTP):
  - Địa chỉ IPv4 đơn lẻ (ví dụ: `192.168.1.1`)
  - Dải địa chỉ IPv4 (ví dụ: `192.168.1.1-192.168.1.10`)
  - Ký hiệu CIDR (ví dụ: `192.168.1.0/24`)
  - Hostname hoặc FQDN (ví dụ: `server.example.com`)
  - Danh sách nhiều mục tiêu phân tách bằng dấu phẩy (ví dụ: `192.168.1.1,192.168.1.10-20,10.0.0.0/24`) — *đặt giá trị trong dấu ngoặc kép trong tệp CSV nếu có chứa dấu phẩy*
- `Method`: Phương thức xác thực (`ssh`, `http`, `https`, `telnet`, `windows`, `ftp`). Mặc định là `ssh` nếu để trống.
  - `windows` hỗ trợ định dạng `DOMAIN\username`.
  - `http`/`https` mặc định sử dụng xác thực HTTP plaintext.
- `Username` và `Password`, **hoặc** một cột gộp `Username/password` (tách bằng ký tự `--upd`, mặc định là `/`).

**Ví dụ `targets.csv`:**

```csv
Name,IP,Username,Password,Method
web-server,192.168.1.10,admin,password123,ssh
dc01,192.168.1.20,CORP\administrator,P@ssw0rd,windows
firewall,192.168.1.1:5443,admin,admin123,https
```

**Chạy quét:**

```bash
python auto_nessus.py targets.csv --name "Project_Scans"
```

**Các tùy chọn:**

| Tham số | Mô tả | Mặc định |
| :--- | :--- | :--- |
| `file` | Đường dẫn tới tệp `.csv` hoặc `.xlsx` | *(bắt buộc)* |
| `--name`, `-n` | Tên thư mục trên Nessus (tạo mới nếu chưa có) và thư mục lưu kết quả cục bộ | *(bắt buộc)* |
| `--type` | Mẫu quét: `basic`, `malware`, `web`, `advanced` | `basic` |
| `--max`, `-m` | Số lượng bản quét chạy đồng thời tối đa | `5` |
| `--delimiter`, `-d` | Ký tự phân tách cột trong CSV | `,` |
| `--upd` | Ký tự phân tách cho cột `Username/password` | `/` |
| `--no_save` | Bỏ qua bước tải báo cáo HTML về máy | `False` |

---

### 2. Tổng hợp kết quả quét ra Excel (`aggregator.py`)

Tải và phân tích tất cả các bản quét đã hoàn thành từ thư mục Nessus được chỉ định, sau đó tổng hợp kết quả vào tệp `<name>/vulnerability_report_<YYYYMMDD_HHMMSS>.xlsx`.

```bash
python aggregator.py --name "Project_Scans"
```

Tệp Excel được tạo ra gồm ba sheet:

1. **Scan Information**: Tên bản quét, số lượng máy chủ mục tiêu / đã quét / có xác thực, thời gian bắt đầu/kết thúc và thời lượng quét.
2. **Vulnerability Summary**: Hệ điều hành và số lượng lỗ hổng Critical/High/Medium/Low theo từng máy chủ, kèm hàng tổng kết `TOTAL`.
3. **Vulnerability Details**: Danh sách lỗ hổng mức Low, Medium, High và Critical đã loại bỏ trùng lặp theo từng máy chủ, kèm liên kết trực tiếp tới plugin của Tenable.

---

### 3. Tải báo cáo HTML (`download.py`)

Tải báo cáo HTML (sử dụng mẫu `Vulnerability Operations`) cho tất cả các bản quét đã hoàn thành trong một thư mục Nessus vào `./<name>/`:

```bash
python download.py --name "Project_Scans"
```

## Cấu trúc dự án

```text
auto_nessus/
├── auto_nessus.py      # Tạo, chạy quét hàng loạt và tải báo cáo
├── aggregator.py       # Phân tích tệp .nessus và xuất báo cáo Excel
├── download.py         # Tải hàng loạt báo cáo HTML từ một thư mục Nessus
├── disable_update.py   # Tắt tính năng tự động cập nhật phần mềm của Nessus
├── utils.py            # Các hàm dùng chung cho Nessus client, thư mục, báo cáo và logging
└── requirements.txt    # Danh sách thư viện Python phụ thuộc
```
