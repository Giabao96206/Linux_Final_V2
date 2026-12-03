# Báo cáo phishing và tự tìm tên miền nghi giả mạo

## Hai luồng độc lập

1. Nhập dữ liệu từ sáu nguồn bên ngoài, lưu tên nguồn, URL gốc và thời gian nhập. Đây là báo cáo của nguồn, không phải Watcher tự xác nhận tất cả đều là phishing.
2. Watcher tự tìm ứng viên liên tục cho tên miền trong **Theo dõi tên miền đáng ngờ → Tên miền cần bảo vệ**. Worker sinh biến thể DNS, tìm kiếm công khai qua SearxNG và máy chủ quan sát luồng chứng thư đang kết nối. Tác vụ tự tìm không cần API key của nhà cung cấp danh sách phishing.

Worker nhận việc mới ngay sau khi xong việc trước, không chờ cron hai giờ. Mỗi máy chạy tối đa hai việc đồng thời. Thời gian tải feed tuân thủ tần suất nguồn và `Retry-After`; lúc feed chưa đến lượt cập nhật, worker vẫn làm DNS, tìm kiếm, RSS và các việc khác. Không thể bảo đảm tìm thấy mọi tên miền giả mạo trên Internet.

## Nguồn đã tích hợp

| Nguồn | Dữ liệu | Khoảng tải tối thiểu |
| --- | --- | --- |
| OpenPhish Community | Danh sách URL | 12 giờ |
| Phishing Army | Danh sách tên miền | 1 giờ |
| Phishing.Database | Danh sách tên miền active | 6 giờ |
| CERT Polska | Danh sách cảnh báo tên miền lừa đảo/phishing | 5 phút |
| Phishunt | JSON feed active | 1 giờ |
| PhishStats | JSON API, 100 báo cáo mới nhất | 6 giờ |

Nguồn JSON và file đều được tải công khai, không cần nhập key mới. PhishStats anonymous giới hạn 50 request/IP/ngày; mức sáu giờ giữ dư địa cho nhóm năm máy dùng chung IP khi mất kết nối máy chủ. API này chỉ trả cửa sổ báo cáo gần nhất; thiếu một tên miền ở lần tải kế tiếp không chứng minh tên miền đã hết nguy hiểm. Với nguồn là snapshot đầy đủ, bản ghi biến mất được đánh dấu không còn trong snapshot, không tự chuyển sang “đã xử lý”.

Tài liệu nguồn:

- [OpenPhish: Community cập nhật 12 giờ](https://openphish.com/phishing_feeds.html)
- [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database)
- [CERT Polska và các định dạng xuất](https://cert.pl/en/warning-list/)
- [Phishunt: feed JSON và API](https://phishunt.io/api/)
- [PhishStats: API và hạn mức](https://phishstats.info/api-docs)

## Cách dùng trên web

1. Thêm tên miền hợp lệ cần bảo vệ, ví dụ `microsoft.com`, `vietcombank.com.vn`, `fpt.com.vn`, ở mục tên miền theo dõi. Worker tự nhận thêm bốn nhóm truy vấn cho mỗi tài sản.
2. Thêm những tên miền chính thức khác của cùng tổ chức vào **Tên miền hợp lệ** để giảm nghi vấn sai. Tên miền chính thức và tên miền con của nó được loại khỏi kết quả tự tìm.
3. Mở **Báo cáo phishing và tên miền nghi giả mạo**. Bộ lọc **Cách phát hiện** cho phép chọn báo cáo nguồn bên ngoài, tìm kiếm công khai, DNS, chứng thư hoặc báo cáo thủ công.
4. Xem **Tên miền được bảo vệ**, **Điểm nghi vấn**, lý do và nguồn. Điểm là quy tắc xếp ưu tiên kiểm tra, không phải xác suất phishing.
5. Kiểm tra bằng chứng rồi tự đặt trạng thái “Đã xác nhận” hoặc “Dương tính giả”. Thu thập lại không ghi đè ghi chú và trạng thái do người dùng đặt.

Ví dụ quy tắc: nếu một hostname bên ngoài chứa tên thương hiệu cùng từ khóa `login`, `verify`, `secure` hoặc `gift`, và phân giải ra DNS công khai, nó có thể được lưu là nghi vấn. Trang tin chỉ nhắc thương hiệu trong đường dẫn nhưng hostname không mang dấu hiệu phù hợp sẽ không tự thành phát hiện. Đây là ví dụ quy tắc, không tuyên bố một tên miền minh họa cụ thể đang là website phishing thật.

## Tự tìm hoạt động thế nào

- **dnstwist:** tìm biến thể sai chính tả/homoglyph đã đăng ký. Các cảnh báo hiện có tiếp tục hoạt động; kết quả cũng xuất hiện trong bảng báo cáo dưới nguồn `Watcher dnstwist`.
- **DNS có mục tiêu:** sinh các tổ hợp thương hiệu với từ khóa đăng nhập/xác minh/quà tặng trên nhiều TLD. Phân giải A/AAAA có giới hạn thời gian; chỉ lưu địa chỉ công khai.
- **Tìm kiếm công khai:** truy vấn qua SearxNG nội bộ, lấy URL từ kết quả tìm kiếm rồi đối chiếu thương hiệu, danh sách hợp lệ và DNS. Không gọi API danh sách phishing để quyết định kết quả này. Nếu tìm kiếm lỗi, bước DNS vẫn tiếp tục.
- **Chứng thư:** máy chủ dùng luồng CertStream đã cấu hình để quan sát các hostname khớp dấu hiệu thương hiệu. Chứng thư chứng minh hostname đã được quan sát trong luồng, không chứng minh đó là phishing.

Bộ tự tìm mới không tải trang đăng nhập của website ứng viên hoặc gửi thông tin vào đó. Tên miền và URL nguy hiểm được làm mờ trên bảng. Danh sách nguồn lỗi/được cập nhật nằm trong phần **Các nguồn đã cấu hình**.

## Cập nhật nhóm worker

Máy chủ đã được nâng cấp trong môi trường này. Khi tự triển khai ở nơi khác, cập nhật mã nguồn, chạy `migrate`, rồi bật hai file Compose máy chủ như hướng dẫn cluster.

Bốn máy worker chạy trong thư mục `Linux_Final_V2/Watcher`:

```bash
git pull --ff-only
docker compose -f compose.worker.yml up -d --force-recreate worker
docker compose -f compose.worker.yml logs -f --tail=30 worker
```

Giữ nguyên `.env.worker`, secret và volume `worker_state`. Worker phiên bản cũ vẫn nhận các loại việc cũ; server không giao tác vụ mới mà worker không hỗ trợ. Cần cập nhật để máy đó tham gia tự tìm bằng DNS/tìm kiếm và nhận thêm các nguồn mới.

Hàng đợi offline vẫn hoạt động: sau lần nhận catalog thành công, worker tiếp tục quét theo tài sản đã lưu và giữ kết quả cục bộ khi máy chủ tắt. Luồng chứng thư trung tâm và website quản trị phụ thuộc máy chủ; các worker DNS/tìm kiếm không phụ thuộc API phishing. Xem thêm [hướng dẫn năm máy](HUONG_DAN_CLUSTER_5_MAY.md).

Feed lớn được giới hạn 32 MB dữ liệu giải nén; Phishing.Database có tối đa 10 phút tải, các feed khác tối đa 3 phút, cùng timeout khi đường truyền ngừng trả dữ liệu. Lỗi một nguồn được ghi trạng thái và thử lại theo hạn mức, không dừng các nguồn/tác vụ khác.
