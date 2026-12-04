# Điều khiển Watcher bằng Telegram

Bot dùng chung API, dữ liệu và hàng đợi quét với giao diện web. Bot không cần mật khẩu web của bạn hoặc secret của worker. Một tài khoản dịch vụ Watcher riêng được cấp quyền cho các mô hình mà bot quản lý; tài khoản này không có mật khẩu đăng nhập, không phải staff/superuser và không được cấp quyền quản lý người dùng hoặc connector.

## Tạo và cấu hình lần đầu

1. Mở đúng [@BotFather](https://t.me/BotFather), gửi `/newbot`, đặt tên và username kết thúc bằng `bot`.
2. Lưu token riêng, điền vào `Watcher/.env.telegram`. Không đưa file thật lên GitHub.
3. Từ thư mục `Watcher`, chạy:

```bash
cp -n .env.telegram.example .env.telegram
chmod 600 .env.telegram
# Mở .env.telegram bằng trình soạn thảo và điền TELEGRAM_BOT_TOKEN.
python3 scripts/setup_telegram.py
```

Script nhận cả các tên biến cũ `BOT_TELE_TOKEN`, `BOT_TELE_TELE`, rồi chuẩn hóa thành `TELEGRAM_BOT_TOKEN`. Script cấp API token cho tài khoản `_watcher_telegram_service`, ghi trực tiếp vào file riêng, không in token ra màn hình. Không cần dùng tài khoản web quản trị làm tài khoản của bot.

Bật bot trên máy chủ đã chạy Watcher:

```bash
docker compose --env-file .env.vm -f compose.vm.yml -f compose.cluster.yml -f compose.telegram.yml up -d --no-deps telegram_bot
```

Khi danh sách quyền còn rỗng, bot chỉ trả `/id` và hướng dẫn cấp quyền; không cho điều khiển dữ liệu. Mở bot của bạn, gửi `/id`, lấy **User ID của tài khoản người dùng**, rồi cấp quyền bằng ID đó:

```bash
# Thay 123456789 bằng Telegram User ID thật do /id trả về.
python3 scripts/setup_telegram.py --allow 123456789
docker compose --env-file .env.vm -f compose.vm.yml -f compose.cluster.yml -f compose.telegram.yml up -d --no-deps --force-recreate telegram_bot
```

Không dùng ID bot hoặc phần số đứng trước dấu hai chấm trong token. Để cấp cho nhiều người tin cậy, dùng `--allow 123456789,234567890`. Các ID trong danh sách có cùng quyền điều khiển các mục của bot, bao gồm sửa/xóa sau xác nhận. Không dùng username làm căn cứ cấp quyền. Bot chỉ xử lý dữ liệu Watcher trong chat riêng; không trả dữ liệu điều khiển vào nhóm.

Nếu dùng Docker cần quyền quản trị, thêm `sudo` vào lệnh Docker hoặc chạy script từ tài khoản có quyền Docker.

## Các menu đã hỗ trợ

| Menu | Chức năng |
| --- | --- |
| Từ khóa RSS | Danh sách phân trang, thêm/sửa/xóa, quét từng từ khóa, quét toàn bộ RSS, xem bài liên quan, xem tóm tắt đã lưu |
| Tên miền bảo vệ | Danh sách, thêm/sửa/xóa, yêu cầu dnstwist qua hàng đợi hiện có, xem các tên miền nghi giả mạo của đúng mục đã chọn |
| Nguồn RSS | Danh sách phân trang gọn, thêm/sửa/xóa URL nguồn, yêu cầu thu thập RSS |
| Miền phishing | Xem feed đã nhập, tìm tên miền, thêm báo cáo nghi giả mạo thủ công |
| Website theo dõi | Thêm/sửa/xóa tên miền; bộ giám sát website hiện có kiểm tra và lưu cảnh báo; xem cảnh báo website |
| Từ khóa rò rỉ | Thêm/sửa/xóa mẫu văn bản; bộ thu thập Data Leak hiện có xử lý; xem dấu hiệu đã tìm thấy |
| Miền hợp lệ | Thêm/sửa/xóa mục trong danh sách tên miền hợp lệ |
| Từ loại trừ | Thêm/sửa/xóa từ không cần đưa vào kết quả |
| Cảnh báo | Xem cảnh báo tên miền gần nhất, bật/tắt nhận tóm tắt cảnh báo mới từ lúc bật |
| CVE / Ransomware | Xem các bản ghi mới được các bộ thu thập hiện có nhập về |
| Worker | Máy online/chưa kết nối, số việc hoàn tất, số kết quả chờ được báo gần nhất |
| Tổng quan | Số nguồn RSS, nguồn tự tìm, tên miền bảo vệ, cảnh báo và chế độ thu thập |
| Mở web | Mở giao diện web cho biểu đồ, cấu hình nâng cao, AI, export và các tùy chọn chưa được đưa vào bot |

Nút tóm tắt chỉ đọc bản đã lưu, không tự gọi OpenAI hoặc tạo chi phí AI. Việc tạo lại tóm tắt, sửa cấu hình model/connector, export tích hợp và chỉnh các luật nâng cao tiếp tục thực hiện trên web.

`/start`, `/menu`: menu chính. `/id`: User ID của mình. `/status`: tổng quan. `/cancel`: hủy nhập hoặc xác nhận đang chờ. Nút xóa yêu cầu xác nhận riêng có hạn; hủy hoặc chuyển menu sẽ hủy xác nhận cũ.

Tên miền đáng ngờ được viết dạng `example[.]com` và bot tắt xem trước liên kết. Bản ghi nghi ngờ hoặc từ feed vẫn cần kiểm chứng; bot không tự kết luận website đã được xác nhận phishing chỉ từ việc giống tên.

## Cách bot trình bày kết quả trên Telegram

- Nội dung tóm tắt/CVE được chuyển từ HTML lưu cho web sang văn bản: bỏ thẻ, class, style, script; giữ đoạn, danh sách và nội dung đọc được.
- Tóm tắt dài được chia thành trang có nút **Trang trước / Trang tiếp**, thay vì đẩy nhiều khối HTML vào chat. Bot giữ nguyên ngôn ngữ nội dung đã lưu, không tự gọi AI để dịch.
- Bài liên quan có tiêu đề rút từ đường dẫn, nguồn, thời gian và nút **Mở bài**; mỗi trang tối đa năm bài. Đây không phải tiêu đề được lấy thêm từ website.
- Kết quả tên miền có phân trang, tên miền được viết dạng an toàn và nhắc rõ kết quả tương tự chưa tự chứng minh phishing.
- Trạng thái cảnh báo, thông báo xác nhận và lỗi nhập liệu dùng câu dễ hiểu, không trả mã `pending`, JSON lỗi hoặc định dạng bảng web.
- Bot không dùng HTML/Markdown parse mode cho dữ liệu nguồn. Chuỗi dài được chia theo giới hạn Unicode của Telegram để không cắt hỏng emoji.

## Một lượt thử

1. Gửi `/start`.
2. Chọn **Từ khóa RSS → Thêm**, gửi một từ khóa, ví dụ `Microsoft`.
3. Nếu từ đã có, bot trả lại mục hiện có. Chọn **Quét ngay**.
4. Bot xác nhận đã đưa vào hàng đợi; thời gian hoàn tất phụ thuộc số nguồn, worker và khả năng truy cập nguồn.
5. Khi lượt quét hoàn tất hoặc thất bại, bot gửi thông báo; dùng **Xem kết quả** để xem bài liên quan.
6. Thử tương tự với **Tên miền bảo vệ**, rồi xem **Worker** để biết máy nào đang tham gia quét.

Quét RSS/tên miền không chạy trực tiếp trong vòng nhận tin Telegram. Bot theo dõi lượt quét trên hệ thống hiện có, gộp yêu cầu đang chờ cho cùng mục trong một chat và không báo hoàn tất chỉ vì có kết quả của một lượt cũ. Các lượt thu thập liên tục trên web/worker vẫn hoạt động bình thường.

## Khởi động, xem log, cập nhật

```bash
# Kiểm tra mà không hiển thị token
docker compose --env-file .env.vm -f compose.vm.yml -f compose.cluster.yml -f compose.telegram.yml exec telegram_bot python /app/telegram_bot.py --check-config

# Xem log
docker compose --env-file .env.vm -f compose.vm.yml -f compose.cluster.yml -f compose.telegram.yml logs -f --tail=40 telegram_bot

# Sau khi đã cập nhật mã nguồn, nạp lại API và bot
docker compose --env-file .env.vm -f compose.vm.yml -f compose.cluster.yml -f compose.telegram.yml up -d --no-deps --force-recreate watcher telegram_bot
```

Bot dùng long polling ra HTTPS Telegram, không cần mở cổng webhook ra Internet. Chỉ chạy một container cho một token; hai tiến trình cùng `getUpdates` sẽ xung đột. Token Telegram và API token được giữ trong `.env.telegram`, quyền `600`. Trạng thái hội thoại, ID cập nhật đã xử lý, lượt quét đang chờ và hàng đợi tin nhắn nằm trên volume `telegram_state`; giữ volume này khi cập nhật.

Khi Telegram mất kết nối, tin chờ gửi được giữ lại. Nếu Telegram nhận tin nhưng phản hồi xác nhận bị mất, thông báo có thể được gửi lại; không cam kết giao tin đúng một lần tuyệt đối. Khi Watcher tạm ngừng, bot báo không truy cập được hệ thống và tiếp tục thử kiểm tra lượt quét sau đó.

Bot hiện chạy trên máy chủ Watcher: máy chủ tắt thì bot cũng dừng. Các worker đã có danh sách việc vẫn có thể quét và lưu hàng đợi offline theo hướng dẫn cluster; chúng không biến thành một máy chủ Telegram thay thế. Người dùng điện thoại không cần Tailscale để nhắn lệnh cho bot, nhưng cần đường truy cập phù hợp (ví dụ Tailscale) để mở địa chỉ web nội bộ.

## Thu hồi và đổi khóa

Gỡ User ID khỏi danh sách bằng `setup_telegram.py --allow` với danh sách mới rồi tạo lại container bot. Dùng `--allow ''` để trở về chế độ chỉ `/id`. Đổi token Telegram bằng BotFather, cập nhật `.env.telegram` và tạo lại container.

Nếu cần đổi API token dịch vụ:

```bash
python3 scripts/setup_telegram.py --rotate
docker compose --env-file .env.vm -f compose.vm.yml -f compose.cluster.yml -f compose.telegram.yml up -d --no-deps --force-recreate telegram_bot
```

`--rotate` chỉ thu hồi các API token của tài khoản dịch vụ bot, không đăng xuất các tài khoản web khác.
