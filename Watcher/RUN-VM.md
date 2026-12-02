# Chạy Watcher trên máy ảo Linux

Cấu hình Docker riêng: `compose.vm.yml`, biến môi trường: `.env.vm`.
Thông tin đăng nhập quản trị nằm trong `ADMIN-CREDENTIALS.local` (chỉ chủ sở hữu đọc được).

Truy cập từ máy ảo: http://localhost:9002/#/login

Truy cập từ máy thật cùng mạng: http://192.168.201.128:9002/#/login

Trang quản trị: http://192.168.201.128:9002/admin/

Chạy các lệnh sau trong thư mục chứa tài liệu này:

```bash
# Khởi động, tự chạy lại sau khi Docker/máy ảo khởi động
sudo docker compose --env-file .env.vm -f compose.vm.yml up -d

# Trạng thái
sudo docker compose --env-file .env.vm -f compose.vm.yml ps

# Xem log
sudo docker compose --env-file .env.vm -f compose.vm.yml logs --tail=100 -f watcher

# Dừng, giữ dữ liệu
sudo docker compose --env-file .env.vm -f compose.vm.yml down

# Đổi mật khẩu quản trị
sudo docker compose --env-file .env.vm -f compose.vm.yml exec watcher python manage.py changepassword admin
```

Dữ liệu MySQL và bộ nhớ đệm mô hình được giữ trong Docker volumes.
Không thêm `-v` vào lệnh `down` nếu cần giữ dữ liệu.
Không chia sẻ hoặc commit `.env.vm` và `ADMIN-CREDENTIALS.local`.

Nếu IP máy ảo thay đổi, cập nhật `ALLOWED_HOSTS` trong `.env.vm`, chạy lại lệnh khởi động và dùng IP mới để truy cập.

Nguồn RSS, danh sách từ loại trừ và nhóm người dùng được tạo bởi `populate_db`.
Watcher thu thập dữ liệu theo lịch, nên dashboard ban đầu có thể còn trống.
Các tích hợp SMTP, Slack, MISP, TheHive và nhà cung cấp AI cần thông tin riêng; cấu hình ở trang Connectors khi cần.
Đây là cấu hình sử dụng trong máy ảo/mạng nội bộ qua HTTP.

## Ngôn ngữ giao diện

Chọn **Tiếng Việt**, **English** hoặc **Việt – Anh** trên thanh menu.
Mặc định là Tiếng Việt; lựa chọn được nhớ riêng trên trình duyệt. Khi đổi ngôn ngữ,
trang tải lại để cập nhật cả nhãn biểu đồ và bộ lọc. Nội dung tin tức từ bên ngoài,
tên miền, IP, mã CVE và dữ liệu do người dùng nhập được giữ nguyên.

Bản dịch của giao diện chính nằm trong `Watcher/Watcher/frontend/src/i18n/vi.json`.
Trang Django Admin và thông báo do dịch vụ bên ngoài trả về có thể vẫn dùng tiếng Anh.

Compose gắn thư mục frontend đã build vào container, nên bản dịch còn nguyên sau khi
khởi động lại hoặc tạo lại container. Sau khi sửa giao diện, từ thư mục dự án:

```bash
cd Watcher
npm run test:language
npm run build
cd ..
sudo docker compose --env-file .env.vm -f compose.vm.yml restart watcher
```

Nếu chưa cài thư viện frontend, dùng Node.js hiện hành tương thích với Babel 8 và chạy
`CYPRESS_INSTALL_BINARY=0 npm ci` trong thư mục chứa `package.json` trước khi build.
Nếu trình duyệt còn hiển thị bản cũ, nhấn **Ctrl+F5**.

## Quét tên miền ngay

Mở **Theo dõi tên miền đáng ngờ**, tìm bảng **Tên miền gốc cần bảo vệ**,
rồi bấm **Quét ngay** ở dòng tên miền cần kiểm tra. Nếu bảng đang ẩn,
bấm nút **Tên miền gốc cần bảo vệ** trên thanh công cụ để hiện lại.

Lượt quét chạy nền và hiển thị **Chờ đến lượt quét** hoặc **Đang quét**.
Khi hoàn tất, dòng tên miền hiển thị số cảnh báo mới và tổng số cảnh báo.
Bấm **Xem kết quả** để lọc bảng cảnh báo theo tên miền đó và nguồn dnstwist.
Kết quả và thống kê tự cập nhật; tải lại trang vẫn xem được lượt quét đang chạy.

Chỉ người có quyền sửa tên miền theo dõi mới được bắt đầu quét. Hệ thống chạy
một lượt quét thủ công tại một thời điểm, tối đa bốn lượt đang chạy/chờ.
Bấm lặp khi tên miền đang quét sẽ dùng lại cùng một lượt quét.
Trạng thái quét thủ công được giữ trong tiến trình web hiện tại; khởi động lại
dịch vụ sẽ dừng lượt chưa xong và xóa trạng thái này. Cảnh báo đã lưu trong MySQL
vẫn được giữ. Lịch quét tự động mỗi hai giờ vẫn hoạt động.

**0 cảnh báo mới** có thể có nghĩa là các tên miền gần giống đã được ghi nhận
từ lần trước; xem thêm tổng số và bảng kết quả. Các cảnh báo dnstwist cần được
đánh giá, không tự khẳng định tên miền là độc hại.

## Các chức năng khác và ví dụ đang theo dõi

Các ví dụ dưới đây đã được thêm vào cấu hình thật ngày 29/11/2026.
Mở Watcher, đăng nhập và tải lại trang để thấy dữ liệu mới.
Nếu không thấy một bảng, bấm nút tên bảng trên thanh công cụ để hiện lại.
Nếu không thấy một dòng ví dụ, dùng tìm kiếm, phân trang hoặc đổi **Số mục mỗi trang**
từ Tự điều chỉnh sang 50 để xem nhiều dòng hơn.
Các mục có tiền tố `DEMO -` hoặc mã `DEMO-*` là ví dụ thực hành.
Danh sách cấu hình mẫu được lưu trong `monitoring-examples.json`; kết quả kiểm tra
được lưu trong `monitoring-examples-results.json`.

### 1. Theo dõi tin bảo mật bằng từ khóa và RSS

Vào **Theo dõi an ninh mạng → Từ khóa theo dõi**.

Đã thêm bảy từ khóa: `Microsoft`, `Windows`, `Fortinet`, `Cisco`, `Chrome`,
`ransomware`, `lừa đảo`. Đây là từ khóa theo dõi bài viết; chúng độc lập với từ khóa tên miền
trong chức năng DNS.

- Bấm một dòng, ví dụ **Windows**, để mở danh sách bài viết gốc có chứa từ khóa.
- Bấm **Thêm từ khóa** để thêm sản phẩm, nhà cung cấp hoặc tên tổ chức bạn quan tâm.
- Bấm biểu tượng sửa để chỉnh từ khóa/mức cảnh báo; xóa khi không muốn theo dõi nữa.
- Mức Chú ý/Đáng chú ý/Rất đáng chú ý tự tăng theo số lần xuất hiện, không phải mức
  nghiêm trọng của một lỗ hổng.

Trong cùng trang, mở bảng **Nguồn dữ liệu / Nguồn RSS** để thêm hoặc xem nguồn:

| Nguồn thật | URL | Tình trạng khi kiểm tra |
|---|---|---|
| CERT-FR | https://www.cert.ssi.gouv.fr/feed/ | HTTP 200 |
| Microsoft Security Update Guide | https://api.msrc.microsoft.com/update-guide/rss | HTTP 200 |
| Cisco Talos | https://blog.talosintelligence.com/rss/ | HTTP 200; nguồn đã có sẵn được giữ lại |
| Khoa học công nghệ - VnExpress | https://vnexpress.net/rss/so-hoa.rss | HTTP 200; bài viết tiếng Việt |

Lượt đọc thử ban đầu với ba nguồn quốc tế bằng bộ thu thập của Watcher: 33 URL bài viết khác nhau
được liên kết với từ khóa. Tại lần kiểm tra: Windows có 22 bài, Microsoft 16,
Cisco 13, Chrome 6, ransomware 6; Fortinet chưa có kết quả trong mẫu bài vừa đọc.
Một bài có thể khớp nhiều từ khóa. Những con số này tiếp tục thay đổi theo dữ liệu mới.
Lịch thu thập RSS mặc định chạy mỗi 30 phút; vì phải đọc nhiều nguồn, kết quả có thể
xuất hiện sau thời điểm bắt đầu tác vụ.

### 2. Quy tắc theo dõi CVE

Vào **Theo dõi an ninh mạng → Quy tắc theo dõi → Thêm quy tắc**:

1. Đặt tên dễ nhận biết.
2. Nhập từ khóa, phân cách bằng dấu phẩy.
3. Chọn phạm vi **Chỉ CVE**, để quy tắc hoạt động rồi lưu.
4. Về trang chủ, mở bảng **Lỗ hổng CVE → Kết quả khớp quy tắc của tôi**.
5. Mở chi tiết mã CVE để đọc mô tả, điểm/mức nghiêm trọng nếu nguồn cung cấp và tài liệu tham khảo.

Đã thêm:

| Quy tắc | Từ khóa | Kết quả kiểm tra |
|---|---|---|
| DEMO - Microsoft và trình duyệt | Microsoft, Windows, Chrome, Firefox | Sẵn sàng đối chiếu CVE mới; chưa khớp dữ liệu đang có |
| DEMO - ImageMagick và Ruby | ImageMagick, ruby-magick | Hai lượt khớp cho cùng một CVE thật: CVE-2023-5349 |

Nguồn đối chiếu CVE mẫu: https://access.redhat.com/security/cve/CVE-2023-5349

Từ khóa khớp ở đây chỉ có nghĩa mô tả CVE nhắc tới sản phẩm đó. Watcher không tự
kiểm kê phần mềm trên máy của bạn, không tự chứng minh máy bị ảnh hưởng và không tự vá.
Chức năng lấy dữ liệu CVE chạy theo chu kỳ 30 phút.

### 3. Theo dõi báo cáo ransomware

Trong **Quy tắc theo dõi**, chọn phạm vi **Chỉ mã độc tống tiền** để theo dõi
tên tổ chức, quốc gia, lĩnh vực hoặc nhóm tấn công xuất hiện trong dữ liệu nguồn.
Về trang chủ, mở bảng **Nạn nhân mã độc tống tiền**, chọn kết quả khớp quy tắc
hoặc danh sách tất cả để tra cứu.

Đã thêm **DEMO - Ransomware ngành y tế và giáo dục** với các từ:
`healthcare`, `hospital`, `education`, `university`, `school`.
Đối chiếu dữ liệu đang có tạo 17 lượt khớp từ khóa trên 14 bản ghi nguồn khác nhau.
Một bản ghi có thể khớp nhiều từ khóa.

Dữ liệu đến từ Ransomware.live/RansomLook và được cập nhật theo chu kỳ 30 phút.
Đây là thông tin do nguồn bên ngoài tổng hợp; cần xác minh trước khi kết luận một
tổ chức thực sự bị tấn công.

### 4. Tìm nội dung công khai bằng chức năng Rò rỉ thông tin

Vào **Rò rỉ thông tin → Mẫu tìm kiếm → Thêm mẫu tìm kiếm**:

1. Nhập cụm từ đặc trưng cần tìm.
2. Để chế độ biểu thức chính quy tắt nếu chỉ tìm từ/cụm từ thông thường.
3. Lưu lại; xem bảng **Cảnh báo**, bấm **Liên kết** để mở URL khớp.
4. Xác minh nội dung. Với kết quả đã xử lý/không liên quan, bấm **Tắt** ở dòng
   cảnh báo; xem lại trong **Cảnh báo đã lưu trữ** khi cần.

Hai mẫu thực tế đã thêm:

| Mẫu tìm kiếm | Kết quả tại lần kiểm tra |
|---|---|
| thalesgroup-cert/Watcher | 1 URL GitHub của chính dự án Watcher |
| OWASP Juice Shop | 63 URL công khai khớp tên dự án |

Đây là ví dụ kiểm tra cơ chế tìm kiếm, không phải thông báo các dự án bị rò rỉ.
Kết quả công khai có thể là tài liệu, kho mã nguồn được phép công bố hoặc bài học.
Thông tin dự án OWASP: https://owasp.org/projects/juice-shop

Watcher tìm qua SearxNG mỗi 5 phút. Riêng thu thập Pastebin yêu cầu tài khoản Pro
và whitelist IP; phần này chưa cấu hình trên máy ảo.

### 5. Giám sát website và thông tin đăng ký tên miền

Vào **Giám sát website**, tìm hai ví dụ đã thêm:

| Website | Mã phiếu | Tình trạng khởi tạo |
|---|---|---|
| www.python.org | DEMO-PYTHON | HTTP 200; đã có IP và dữ liệu nội dung ban đầu |
| www.mozilla.org | DEMO-MOZILLA | HTTP 200; đã có IP và dữ liệu nội dung ban đầu |

Đã bật theo dõi IP, nội dung và máy chủ thư cho cả hai. Đây là các website công khai
dùng làm ví dụ, không phải kết luận chúng đáng ngờ hay độc hại.

- Bấm tên miền để xem cảnh báo liên quan; bấm **Thông tin kỹ thuật** để xem dữ liệu hiện tại.
- Bấm sửa để chọn các loại theo dõi hoặc đặt ngày kết thúc.
- Lần đầu chỉ tạo mốc so sánh. Cảnh báo thay đổi cần có thay đổi thật ở lượt kiểm tra sau.
- Chu kỳ kiểm tra website là 15 phút.
- Theo dõi máy chủ thư chỉ kiểm tra bản ghi MX/hạ tầng mail, không đọc hộp thư.
- Các cờ yêu cầu gỡ bỏ, pháp lý và chặn dùng ghi nhận công việc xử lý; không tự gửi
  yêu cầu pháp lý hay tự chặn website trên máy của bạn.

Trong **Tên miền hợp lệ**, đã bổ sung `python.org`, `mozilla.org`, kèm ghi chú đây
là tên miền tham khảo công khai. Có thể quản lý người phụ trách, ngày hết hạn tên miền,
ngày hết hạn SSL, ghi chú và tình trạng mua lại. Thông tin đăng ký/SSL chỉ được điền
khi lấy được dữ liệu thật, không tạo ngày hết hạn giả để minh họa.

### 6. Theo dõi chứng chỉ mới và nguy cơ chiếm tên miền con

Trong **Theo dõi tên miền đáng ngờ → Từ khóa thương hiệu cần theo dõi**, đã thêm
`thalesgroup-cert`. Watcher dùng từ khóa này để tìm tên miền xuất hiện trong luồng
chứng chỉ công khai. Kết quả mới, nếu có, xuất hiện ở bảng cảnh báo với nguồn
**Luồng chứng chỉ công khai**. Không có kết quả ngay vẫn là trạng thái bình thường;
không tạo chứng chỉ hay tên miền giả để làm mẫu.

Để dùng cho tổ chức của bạn, thêm từ khóa thương hiệu đặc trưng vào bảng này.
Trong **Tên miền gốc cần bảo vệ**, bấm biểu tượng liên kết để xem tên miền con có
nguy cơ bị chiếm. Chức năng này tìm dấu hiệu cấu hình DNS trỏ tới dịch vụ không còn
được sử dụng; vẫn cần kiểm tra thủ công trước khi kết luận có thể bị chiếm.
Nút **Quét ngay** hiện chạy dnstwist tìm biến thể tên miền; không đồng nghĩa quét
tất cả máy chủ, lỗ hổng web hay mọi chức năng của Watcher cùng lúc.

### 7. Thống kê, bản đồ, lịch sử và thao tác hàng loạt

- **Trang chủ:** xem thống kê, biểu đồ xu hướng, đám mây từ khóa, bản đồ nguồn tin,
  CVE và báo cáo ransomware. Phần tự động trích xuất từ khóa/tóm tắt AI cần mô hình
  hoạt động; khác với các từ khóa RSS thủ công đã có bài viết trong ví dụ này.
- **Bộ lọc:** bấm **Hiện bộ lọc**, chọn nguồn, trạng thái, từ khóa/quốc gia/ngày theo
  từng bảng; dùng **Lưu bộ lọc** để tái sử dụng.
- **Lịch sử:** biểu tượng đồng hồ ở một dòng cho biết các thay đổi và người thực hiện.
- **Thêm hàng loạt:** bật **Mỗi mục một dòng**, nhập danh sách, dùng **Xem trước** để
  kiểm tra trước khi lưu. Sau đó xem mục nào thêm thành công, bị bỏ qua hoặc có lỗi.
- **Sửa/xuất hàng loạt:** đánh dấu các dòng, chọn thao tác trên thanh công cụ.
  Xuất sang hệ thống ngoài chỉ thực hiện khi bạn đã có cấu hình và muốn gửi dữ liệu.
- **Bố cục:** kéo tay nắm của bảng để di chuyển, kéo góc để đổi kích thước, dùng nút
  tên bảng để hiện/ẩn; có thể lưu bố cục riêng trong hồ sơ.

### 8. AI, thông báo và các kết nối cần cấu hình riêng

Mở **Hồ sơ của tôi** qua menu tài khoản để đổi giao diện sáng/tối, kích thước chữ,
bố cục và tùy chọn hiển thị. Lựa chọn Việt/Anh ở thanh menu được nhớ trên trình duyệt.

Mở trang **Kết nối dịch vụ**: http://192.168.201.128:9002/#/connectors

| Khả năng có sẵn | Cách dùng | Tình trạng khi kiểm tra |
|---|---|---|
| Tóm tắt AI, báo cáo tuần, tin khẩn | Cấu hình nhà cung cấp, kiểm tra kết nối, chọn mô hình mặc định; xem/tạo lại tóm tắt trên trang chủ | Các nhà cung cấp AI đang tắt; chưa tạo ví dụ AI |
| Email, Slack, Citadel | Cấu hình kết nối và người nhận cho chức năng cần theo dõi | Chưa thiết lập đầy đủ để gửi thông báo |
| MISP, TheHive | Cấu hình URL/khóa; dùng nút Xuất ở cảnh báo khi cần | Đang tắt |
| LDAP, SSO/OIDC | Thiết lập máy chủ/nhà cung cấp danh tính theo hướng dẫn dự án | Đang tắt |
| Phân quyền người dùng | Vào Django Admin, tạo người dùng/nhóm và cấp đúng quyền xem/sửa | Có nhóm phân tích và tài khoản quản trị |
| API và tài liệu tương tác | Mở http://192.168.201.128:9002/api/docs/ để tra cứu endpoint và cách xác thực | Đang hoạt động |

Các ví dụ trên dùng dữ liệu công khai và các dịch vụ đang hoạt động.
Các tích hợp ngoài cần thông tin kết nối của bạn khi muốn sử dụng.

## Điền OpenAI key để tạo tóm tắt bằng GPT-5

File môi trường của cấu hình máy ảo này là `.env.vm` trong thư mục dự án.
Đã chuẩn bị:

```dotenv
OPENAI_API_KEY=
OPENAI_MODEL=openai/gpt-5
OPENAI_BASE_URL=https://api.openai.com/v1
DEFAULT_LLM_PROVIDER=openai
```

Điền API key thật sau dấu `=` của `OPENAI_API_KEY`, rồi lưu file. Watcher dùng
LiteLLM nên tên model có tiền tố `openai/`; tên model trên OpenAI là `gpt-5`.
Tài liệu model: https://developers.openai.com/api/docs/models/gpt-5

Sau khi sửa biến môi trường, chạy từ thư mục dự án:

```bash
sudo docker compose --env-file .env.vm -f compose.vm.yml up -d --no-deps --force-recreate watcher
```

Lệnh `restart` đơn thuần không nạp lại giá trị mới từ file môi trường.
Chờ Watcher khởi động, mở **Kết nối dịch vụ → OpenAI**, bấm **Kiểm tra**.
Sau khi kiểm tra thành công, về tóm tắt từ khóa và bấm **Tạo lại**.
Nếu đã từng lưu trường OpenAI trực tiếp trong Kết nối dịch vụ, giá trị lưu trong
cơ sở dữ liệu được ưu tiên hơn `.env.vm`; dùng nút đặt lại trường để đọc từ file.

Cấu hình này chưa được thử tạo nội dung với OpenAI khi chưa có key thật.

Đã kiểm tra: giao diện, static assets, trang admin và API docs trả HTTP 200; đăng nhập/API xác thực thành công; SearxNG JSON trả kết quả; migrations đầy đủ. Dữ liệu ban đầu: 217 nguồn RSS, 104 từ loại trừ và 2 nhóm người dùng.


## Tự cập nhật RSS và quét từ khóa (01/12/2026)

Bản máy ảo đã gắn thêm thư mục `threats_watcher` từ mã nguồn vào container.
RSS được quét sau khi khởi động khoảng 20 giây và mỗi 30 phút tiếp theo.
Nguồn mới trong bộ nguồn có sẵn chỉ được lưu nếu kiểm tra trả RSS/Atom hợp lệ.
Mỗi lượt tải song song 4 nguồn; nguồn lỗi không làm dừng nguồn khác.

Vào **Theo dõi an ninh mạng → Từ khóa theo dõi**:

1. Thêm từ khóa; hệ thống tự đưa vào hàng đợi sau khi lưu thành công.
2. Bấm **Quét ngay** ở một dòng hoặc **Quét tất cả từ khóa** khi muốn chạy lại.
3. Xem trạng thái, số bài khớp mới; bấm dòng từ khóa để mở danh sách bài.

Trong **Nguồn dữ liệu**, nút **Cập nhật nguồn RSS và quét** bổ sung các nguồn
còn thiếu rồi quét từ khóa. Không cần OpenAI key cho thu thập/tìm từ khóa RSS.

Xem mục 9.1a trong `HUONG_DAN_SU_DUNG_WATCHER.md` để biết giới hạn,
phân quyền và cách đọc số liệu. Các nút này không gọi chức năng quét tên miền.


## Chế độ thu thập liên tục (02/12/2026)

Cấu hình máy ảo khởi chạy web với `WATCHER_CONTINUOUS=1`. Hai bộ thu thập RSS/phishing và DNS chạy nền, xong lượt là chạy tiếp, thay cho lịch RSS 30 phút và dnstwist 2 giờ. Vẫn giữ các lịch riêng cho CVE, ransomware, báo cáo AI và kiểm tra tên miền con.

Cần chạy `python manage.py migrate` trước khi áp dụng bản này vì có các bảng `CollectorState`, `RSSDiscoverySite`, `PhishingReport` và trường nguồn gốc RSS mới. Với quản trị/test, không đặt `WATCHER_CONTINUOUS=1`; biến chỉ được gắn vào lệnh khởi động web trong `compose.vm.yml`.

Dữ liệu và trạng thái lượt đã hoàn tất lưu MySQL. Khởi động lại tự tiếp tục vòng lặp mới; tiến độ chi tiết tác vụ đang dở vẫn là dữ liệu tạm của tiến trình. Khi lỗi kết nối hệ thống chờ ngắn trước khi thử lại, không quay vòng CPU liên tục.

Mở **Theo dõi tên miền đáng ngờ** để xem báo cáo công khai và thêm báo cáo thủ công. Xem mục 9.1a/9.1b trong hướng dẫn sử dụng để hiểu nguồn gốc, giới hạn và cách đối chiếu kết quả.
