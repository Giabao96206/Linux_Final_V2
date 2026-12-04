# Linux Final V2 — Watcher

Bản triển khai Watcher trên máy ảo Ubuntu, bổ sung giao diện Việt–Anh, quét tên miền theo yêu cầu và hướng dẫn sử dụng bằng tiếng Việt.

## Tài liệu

- [Bot Telegram — menu quản lý và quét Watcher](Watcher/HUONG_DAN_TELEGRAM.md)

- [Sáu nguồn phishing và cơ chế tự tìm tên miền nghi giả mạo](Watcher/HUONG_DAN_TIM_TEN_MIEN_GIA_MAO.md)

- [Năm máy cùng quét qua Tailscale — cài worker bằng Git và secret riêng](Watcher/HUONG_DAN_CLUSTER_5_MAY.md)
- [Hướng dẫn sử dụng chi tiết — 25 mục](Watcher/HUONG_DAN_SU_DUNG_WATCHER.md)
- [Cài đặt, vận hành máy ảo và cấu hình OpenAI](Watcher/RUN-VM.md)
- [Tài liệu dự án gốc](Watcher/README.md)
- [Các ví dụ theo dõi đã cấu hình](Watcher/monitoring-examples.json)

## Các phần đã bổ sung

- Hàng đợi worker dùng chung qua API: mọi máy thu thập RSS, tìm tên miền nghi giả mạo; lưu dữ liệu tập trung và hiển thị trạng thái từng máy.
- Khi máy chủ mất kết nối, worker tiếp tục quét theo danh sách đã lưu, giữ kết quả trong SQLite trên máy mình và tự gửi bù khi máy chủ trở lại.
- Lựa chọn Tiếng Việt, English và Việt–Anh cho giao diện chính.
- Nút **Quét ngay** cho từng tên miền, trạng thái chạy nền và nút xem kết quả.
- Liên tục tìm nguồn RSS mới qua tìm kiếm/liên kết RSS, lưu nguồn gốc và thu thập bài; xong lượt là chạy tiếp.
- Liên tục nhập báo cáo phishing công khai, lưu MySQL, phân trang/lọc trên web và thêm tên miền nghi giả mạo thủ công.
- Quét dnstwist nối tiếp liên tục cho các tên miền cần bảo vệ và vẫn hỗ trợ Quét ngay.
- Nút **Quét ngay** theo từ khóa, quét tất cả và cập nhật RSS; tải song song 4 nguồn, tránh đếm lại bài đã lưu.
- API hàng đợi quét có phân quyền, giới hạn lượt chờ và chống yêu cầu trùng.
- Cấu hình Docker Compose riêng cho máy ảo và lưu dữ liệu MySQL trong volume.
- Ví dụ RSS, CVE, ransomware, tìm kiếm công khai và giám sát website.
- Hướng dẫn chuẩn bị OpenAI GPT-5 qua LiteLLM.

## Chuẩn bị cấu hình khi clone

```bash
git clone https://github.com/Giabao96206/Linux_Final_V2.git
cd Linux_Final_V2/Watcher
cp .env.vm.example .env.vm
chmod 600 .env.vm
```

Điền các biến sau trong `.env.vm` trước khi khởi động:

- `DB_PASSWORD`, `DB_ROOT_PASSWORD`: mật khẩu tự đặt cho cơ sở dữ liệu mới.
- `DJANGO_SECRET_KEY`: chuỗi ngẫu nhiên dài.
- `CONNECTORS_ENCRYPTION_KEY`: khóa Fernet, base64 URL-safe từ 32 byte ngẫu nhiên.
- `ALLOWED_HOSTS`: thêm IP hoặc tên miền máy chủ của bạn.
- `OPENAI_API_KEY`: điền khi sử dụng OpenAI; có thể để trống khi chỉ dùng các chức năng theo dõi.

Có thể tạo hai khóa ứng dụng bằng Python, sau đó điền kết quả vào đúng biến:

```bash
python3 -c 'import secrets; print(secrets.token_hex(48))'
python3 -c 'import base64,secrets; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())'
```

Khởi động và khởi tạo dữ liệu lần đầu:

```bash
docker compose --env-file .env.vm -f compose.vm.yml up -d
docker compose --env-file .env.vm -f compose.vm.yml exec watcher python manage.py migrate --noinput
docker compose --env-file .env.vm -f compose.vm.yml exec watcher python manage.py createsuperuser
docker compose --env-file .env.vm -f compose.vm.yml exec watcher python manage.py populate_db
```

Chờ MySQL và Watcher khởi động trước khi chạy các lệnh `exec`. Tùy quyền Docker trên máy, thêm `sudo` ở đầu lệnh.

Truy cập `http://localhost:9002/`. Các địa chỉ IP trong tài liệu máy ảo là thông tin của môi trường đã cài; thay bằng IP máy chủ của bạn khi sử dụng ở nơi khác.

Mã frontend đã build được cung cấp trong repository. Khi sửa frontend, xem lệnh build trong `Watcher/Watcher/package.json` và hướng dẫn vận hành.

## Dữ liệu và thông tin riêng

Repository chứa mã nguồn, tài liệu và bản chụp kết quả mẫu công khai. File môi trường thật, API key, mật khẩu quản trị, cơ sở dữ liệu, thư viện `node_modules` và lịch sử Git của checkout nguồn không nằm trong bản công bố này.

Các file JSON kết quả là bản chụp minh họa; chúng không tự nạp vào cơ sở dữ liệu mới. Xem hướng dẫn để thêm các đối tượng theo dõi tương ứng.

## Nguồn và giấy phép

Phát triển từ [thalesgroup-cert/Watcher](https://github.com/thalesgroup-cert/Watcher). Giữ giấy phép và thông tin tác giả của dự án gốc trong [Watcher/LICENSE](Watcher/LICENSE).
