# Hướng dẫn sử dụng Watcher bằng tiếng Việt

**Dành cho:** người mới sử dụng Watcher trên máy ảo Linux của dự án này.  
**Ngày biên soạn:** 29/11/2026.  
**Phạm vi:** bản đang triển khai bằng `compose.vm.yml`, có giao diện Việt–Anh và nút **Quét ngay** được bổ sung trong quá trình cài đặt.

Tên nút trong tài liệu ưu tiên giao diện **Tiếng Việt**. Một số nhãn, trang quản trị và nội dung lấy từ Internet có thể vẫn dùng tiếng Anh.

## Mục lục

1. [Watcher giúp bạn làm gì?](#1-watcher-giúp-bạn-làm-gì)
2. [Các khái niệm cần biết](#2-các-khái-niệm-cần-biết)
3. [Đăng nhập và làm quen giao diện](#3-đăng-nhập-và-làm-quen-giao-diện)
4. [Chọn đúng chức năng theo nhu cầu](#4-chọn-đúng-chức-năng-theo-nhu-cầu)
5. [Quản lý tên miền hợp lệ](#5-quản-lý-tên-miền-hợp-lệ)
6. [Tìm tên miền gần giống và sử dụng Quét ngay](#6-tìm-tên-miền-gần-giống-và-sử-dụng-quét-ngay)
7. [Theo dõi chứng chỉ và tên miền con](#7-theo-dõi-chứng-chỉ-và-tên-miền-con)
8. [Giám sát thay đổi website](#8-giám-sát-thay-đổi-website)
9. [Theo dõi tin bảo mật bằng RSS và từ khóa](#9-theo-dõi-tin-bảo-mật-bằng-rss-và-từ-khóa)
10. [Theo dõi lỗ hổng CVE](#10-theo-dõi-lỗ-hổng-cve)
11. [Theo dõi báo cáo ransomware](#11-theo-dõi-báo-cáo-ransomware)
12. [Tìm dấu hiệu rò rỉ thông tin](#12-tìm-dấu-hiệu-rò-rỉ-thông-tin)
13. [Tóm tắt AI và cấu hình OpenAI](#13-tóm-tắt-ai-và-cấu-hình-openai)
14. [Thống kê, biểu đồ và bản đồ](#14-thống-kê-biểu-đồ-và-bản-đồ)
15. [Bộ lọc, phân trang và thao tác hàng loạt](#15-bộ-lọc-phân-trang-và-thao-tác-hàng-loạt)
16. [Lịch sử, trạng thái và lưu trữ cảnh báo](#16-lịch-sử-trạng-thái-và-lưu-trữ-cảnh-báo)
17. [Thông báo và kết nối MISP/TheHive](#17-thông-báo-và-kết-nối-mispthehive)
18. [Tài khoản, phân quyền và tùy chỉnh giao diện](#18-tài-khoản-phân-quyền-và-tùy-chỉnh-giao-diện)
19. [API của Watcher](#19-api-của-watcher)
20. [Các ví dụ thật đã thêm](#20-các-ví-dụ-thật-đã-thêm)
21. [Bài thực hành cho người mới](#21-bài-thực-hành-cho-người-mới)
22. [Lịch chạy tự động](#22-lịch-chạy-tự-động)
23. [Xử lý lỗi thường gặp](#23-xử-lý-lỗi-thường-gặp)
24. [Các lệnh vận hành trên máy ảo](#24-các-lệnh-vận-hành-trên-máy-ảo)
25. [Tài liệu và nguồn tham khảo](#25-tài-liệu-và-nguồn-tham-khảo)

---

## 1. Watcher giúp bạn làm gì?

**Watcher theo dõi thông tin công khai trên Internet, tìm những mục liên quan đến đối tượng bạn quan tâm và đưa chúng vào một nơi để xem xét.**

Bạn cho Watcher biết cần quan tâm tên miền nào, thương hiệu nào hoặc sản phẩm nào. Sau đó hệ thống thu thập, so sánh và hiển thị kết quả.

Quy trình thông thường:

```text
Bạn nhập tên miền / từ khóa / quy tắc
                    ↓
Watcher tra cứu DNS, đọc nguồn tin và tìm dữ liệu công khai
                    ↓
Hiển thị bài viết, tên miền gần giống hoặc bản ghi khớp quy tắc
                    ↓
Bạn xem xét và quyết định theo dõi tiếp, đánh dấu hoặc xử lý
```

Ví dụ: bạn dùng Windows và muốn biết có thông tin bảo mật liên quan hay không. Bạn thêm từ khóa `Windows`; Watcher sẽ tập hợp các bài viết chứa từ đó. Bạn mở bài gốc để biết nội dung có liên quan đến mình đến đâu.

### Hiểu đúng về kết quả

- **Tên miền gần giống:** có tên tương tự và có dấu hiệu DNS; cần kiểm tra ai sở hữu, dùng làm gì.
- **Website thay đổi:** dữ liệu hiện tại khác dữ liệu trước đó; có thể là thay đổi bình thường hoặc đáng chú ý.
- **CVE khớp:** mô tả lỗ hổng có từ khóa bạn đặt; cần đối chiếu sản phẩm và phiên bản thực tế.
- **Kết quả tìm kiếm công khai:** một trang có nội dung khớp từ khóa; cần đọc để xác định có thông tin nhạy cảm hay không.
- **Bản ghi ransomware:** thông tin do nguồn bên ngoài tổng hợp; cần xác minh thêm.

Watcher không tự kiểm kê toàn bộ phần mềm trên máy tính của bạn. Nút **Quét ngay** trong bản này dùng để tìm biến thể tên miền bằng dnstwist; nó không thực hiện một cuộc kiểm thử xâm nhập website.

## 2. Các khái niệm cần biết

| Khái niệm | Hiểu đơn giản | Ví dụ |
|---|---|---|
| Tên miền | Tên dùng để truy cập một dịch vụ | `python.org` |
| Tên miền con | Tên nằm bên dưới một tên miền khác | `www.python.org` |
| DNS | Hệ thống tra cứu tên miền và thông tin dịch vụ | Tìm IP của một tên miền |
| IP | Địa chỉ mạng của máy chủ | Một website có thể có nhiều IP |
| MX | Bản ghi cho biết máy chủ nhận email của tên miền | Dùng để theo dõi hạ tầng thư |
| SSL/TLS | Chứng chỉ và cơ chế mã hóa kết nối HTTPS | Chứng chỉ của website |
| RSS | Nguồn bài viết có thể đọc tự động | Nguồn tin VnExpress hoặc CERT-FR |
| CVE | Mã định danh một lỗ hổng đã được công bố | `CVE-2023-5349` |
| Ransomware | Mã độc tống tiền | Watcher theo dõi báo cáo từ nguồn công khai |
| Quy tắc theo dõi | Danh sách từ khóa dùng để tìm bản ghi liên quan | Tìm CVE nhắc đến `ImageMagick` |
| Cảnh báo | Một mục cần được xem xét | Tên miền gần giống vừa được tìm thấy |
| Cảnh báo nhầm | Kết quả đã được kiểm tra và xác định không phải mối đe dọa trong ngữ cảnh theo dõi | Tên miền hợp lệ của cùng tổ chức |

**Lưu ý về từ khóa:** từ khóa trong **Theo dõi an ninh mạng**, **Rò rỉ thông tin** và **Theo dõi tên miền đáng ngờ** phục vụ ba mục đích khác nhau. Thêm ở một nơi không tự thêm vào hai nơi còn lại.

## 3. Đăng nhập và làm quen giao diện

### 3.1. Địa chỉ truy cập

| Mục | Địa chỉ |
|---|---|
| Đăng nhập từ máy ảo | http://localhost:9002/#/login |
| Đăng nhập từ máy thật cùng mạng | http://192.168.201.128:9002/#/login |
| Trang chủ | http://192.168.201.128:9002/#/ |
| Quản trị Django | http://192.168.201.128:9002/admin/ |

Địa chỉ IP trên là địa chỉ khi cài đặt. Nếu IP máy ảo thay đổi, sử dụng IP mới và cập nhật `ALLOWED_HOSTS` trong `.env.vm` khi cần.

Tài khoản quản trị đã tạo là `admin`. Mật khẩu được lưu trong file `ADMIN-CREDENTIALS.local` tại thư mục dự án; tài liệu này không chứa mật khẩu.

### 3.2. Chọn ngôn ngữ

Trên thanh menu có ba lựa chọn:

- **Tiếng Việt:** ưu tiên nhãn tiếng Việt.
- **English:** nhãn tiếng Anh.
- **Việt – Anh:** hiện tiếng Việt và tiếng Anh trong ngoặc.

Lựa chọn được nhớ trên trình duyệt. Nội dung bài viết gốc và dữ liệu từ nguồn ngoài có thể vẫn bằng ngôn ngữ gốc.

### 3.3. Khi không thấy bảng hoặc dữ liệu

1. Tìm thanh công cụ gồm các nút tên bảng, ví dụ **Thống kê**, **Quy tắc theo dõi**.
2. Bấm tên bảng để hiện lại nếu bảng đang ẩn.
3. Nếu bảng đang thu gọn, bấm nút mở rộng ở tiêu đề bảng.
4. Kiểm tra **Hiện bộ lọc** và xóa các bộ lọc không cần thiết.
5. Kiểm tra phân trang. Có thể đổi **Số mục mỗi trang → 50** để xem nhiều dòng.
6. Nhấn **Ctrl+F5** nếu trình duyệt còn giữ bản giao diện cũ.

Các khung bảng có chiều cao tối thiểu đủ đọc nhiều dòng. Bố cục đã lưu quá thấp được nâng lên mức tối thiểu khi tải trang; sau đó vị trí và chiều cao khung giữ ổn định khi dữ liệu tự cập nhật. Nội dung dài được cuộn bên trong, không tự kéo giãn toàn bộ bố cục. Tiêu đề cột được giữ ở đầu vùng cuộn.

Chế độ **Tự điều chỉnh** chọn số dòng theo khoảng trống thực tế. Bạn có thể chọn 10, 25 hoặc 50 mục mỗi trang và cuộn trong bảng để xem thêm; cũng có thể kéo góc dưới bên phải khung để tăng chiều cao.

## 4. Chọn đúng chức năng theo nhu cầu

| Bạn muốn biết | Chức năng nên dùng |
|---|---|
| Có tên miền nào gần giống thương hiệu của mình? | Theo dõi tên miền đáng ngờ → Tên miền gốc cần bảo vệ |
| Có tên miền mới chứa một từ khóa thương hiệu? | Từ khóa thương hiệu cần theo dõi |
| Website có đổi IP, nội dung hoặc máy chủ thư? | Giám sát website |
| Những tên miền nào đã được xác minh là hợp lệ? | Tên miền hợp lệ |
| Có tin bảo mật liên quan đến Windows, Cisco hoặc một sản phẩm khác? | Theo dõi an ninh mạng → Từ khóa theo dõi |
| Có CVE liên quan đến sản phẩm mình quan tâm? | Quy tắc theo dõi, phạm vi CVE |
| Có báo cáo ransomware liên quan đến một lĩnh vực hoặc tổ chức? | Quy tắc theo dõi, phạm vi Ransomware |
| Một cụm từ hoặc tên dự án xuất hiện ở đâu trên Internet? | Rò rỉ thông tin → Mẫu tìm kiếm |
| Muốn đọc nhanh nội dung nhiều bài viết? | Nguồn và tóm tắt / chức năng AI |
| Muốn xem ai đã sửa một mục? | Lịch sử / Timeline |

## 5. Quản lý tên miền hợp lệ

**Đường dẫn:** http://192.168.201.128:9002/#/legitimate_domains

### Mục đích

Đây là sổ quản lý những tên miền đã được xác minh là hợp lệ trong phạm vi theo dõi. Bạn có thể lưu người phụ trách, ghi chú, ngày đăng ký, ngày hết hạn tên miền, ngày hết hạn SSL và tình trạng mua lại.

DNS Finder cũng sử dụng danh sách này để bỏ qua tên miền hợp lệ và các tên miền con tương ứng trong một số bước phát hiện.

### Cách thêm

1. Mở **Tên miền hợp lệ**.
2. Bấm **Thêm tên miền**.
3. Nhập tên miền, ví dụ `python.org`.
4. Điền người liên hệ, ghi chú hoặc mã phiếu nếu cần.
5. Điền ngày hết hạn khi đã có thông tin chính xác; có thể để trống để hệ thống thử lấy dữ liệu đăng ký/chứng chỉ.
6. Bấm **Thêm**.

Ví dụ tham khảo đã thêm: `python.org`, `mozilla.org` và các tên miền công khai từ những lần thực hành trước. Các tên miền tham khảo không có nghĩa là người dùng máy ảo sở hữu chúng.

### Cách sử dụng hằng ngày

- Lọc tên miền **Sắp hết hạn** hoặc **Đã hết hạn** để xem việc cần xử lý.
- Bấm biểu tượng bút để cập nhật người phụ trách, thời hạn hoặc ghi chú.
- Bấm biểu tượng lịch sử để xem thay đổi.
- Khi xác minh một cảnh báo tên miền là hợp lệ, có thể dùng chức năng **Xuất → Tên miền hợp lệ** thay vì nhập lại.

Ngày hết hạn tên miền và ngày hết hạn SSL là hai thông tin khác nhau. Khi không lấy được dữ liệu đăng ký hoặc chứng chỉ, trường tương ứng có thể còn trống.

## 6. Tìm tên miền gần giống và sử dụng Quét ngay

**Đường dẫn:** http://192.168.201.128:9002/#/dns_finder

### Mục đích

Tìm các tên miền có thể bị dùng để gây nhầm lẫn với tên miền gốc, chẳng hạn đổi một ký tự, thiếu chữ, đảo chữ hoặc đổi đuôi tên miền.

### Cách thêm tên miền và quét

1. Mở **Theo dõi tên miền đáng ngờ**.
2. Tìm bảng **Tên miền gốc cần bảo vệ**.
3. Bấm **Thêm tên miền gốc**.
4. Nhập tên miền, ví dụ `netflix.com`. Nhập phần tên miền, không kèm `https://` hoặc đường dẫn trang.
5. Lưu lại.
6. Ở dòng tên miền vừa thêm, bấm **Quét ngay**.
7. Chờ trạng thái chuyển từ **Chờ đến lượt quét / Đang quét** sang **Quét xong**.
8. Bấm **Xem kết quả**.

**Xem kết quả** sẽ mở bảng cảnh báo, chọn tên miền gốc tương ứng và nguồn **Thuật toán dnstwist**.

### Đọc kết quả

| Trường | Ý nghĩa |
|---|---|
| Tên miền | Tên miền gần giống đã tìm thấy |
| Đối tượng theo dõi / Tên miền gốc | Tên miền mà bạn yêu cầu bảo vệ |
| Nguồn | Cách phát hiện: dnstwist, chứng chỉ công khai hoặc nguy cơ chiếm tên miền con |
| Cách biến đổi tên miền / Fuzzer | Ví dụ đảo chữ, thay ký tự, thay đuôi |
| Trạng thái | Đang chờ đánh giá, nghi ngờ, đã xác nhận hoặc đã xử lý |
| Ngày thêm | Thời điểm bản ghi được đưa vào Watcher |

**Cảnh báo mới** là số cảnh báo vừa được tạo trong lượt quét. **Tổng cộng** là tổng cảnh báo dnstwist đang liên kết với tên miền gốc đó.

Ví dụ từ lượt kiểm tra thật ngày 29/11/2026: quét lại `example.com` tạo 1 cảnh báo mới, nâng tổng lên 124. Đây là kết quả tại thời điểm kiểm tra, không phải số cố định cho mọi lần quét.

### Sau khi tìm được tên miền cần chú ý

1. Đọc thông tin kỹ thuật và kiểm tra ngữ cảnh sử dụng.
2. Ghi chú lý do đánh giá.
3. Nếu cần theo dõi thay đổi tiếp, dùng **Xuất → Giám sát website**.
4. Nếu xác minh là tên miền hợp lệ, dùng **Xuất → Tên miền hợp lệ** hoặc đánh dấu cảnh báo nhầm tùy trường hợp.

### Những tình huống thường gặp

- **0 cảnh báo mới nhưng tổng lớn hơn 0:** các tên miền đã được ghi nhận từ trước; bấm **Xem kết quả** để đọc lại.
- **Chờ đến lượt quét:** đang có lượt thủ công khác chạy trước đó.
- **Không có nút Quét ngay:** kiểm tra quyền sửa tên miền theo dõi của tài khoản.
- **Quét thất bại:** xem thông báo ở dòng tên miền và log dịch vụ.

Bản triển khai này chạy một lượt quét thủ công tại một thời điểm, tối đa bốn lượt đang chạy/chờ. Bấm lặp khi một tên miền đang quét sẽ sử dụng lại cùng lượt quét. Kết quả tự cập nhật; có thể tải lại trang trong khi quét.

Trạng thái tiến độ được giữ trong tiến trình web hiện tại. Khởi động lại dịch vụ sẽ dừng lượt chưa xong và xóa trạng thái tiến độ; cảnh báo đã lưu trong cơ sở dữ liệu vẫn được giữ.

### Nên nhập tên miền gốc hay tên miền con?

Để tìm biến thể nhắm vào thương hiệu, nên bắt đầu với tên miền gốc, ví dụ `python.org`. Tên miền con như `www.python.org` phù hợp khi bạn muốn theo dõi một dịch vụ cụ thể hoặc xem các dấu hiệu liên quan đến tên miền con.

## 7. Theo dõi chứng chỉ và tên miền con

### 7.1. Từ khóa thương hiệu trong luồng chứng chỉ công khai

**Bạn muốn biết:** có chứng chỉ mới cho tên miền chứa từ khóa thương hiệu hay không.

1. Vào **Theo dõi tên miền đáng ngờ**.
2. Mở bảng **Từ khóa thương hiệu cần theo dõi**.
3. Bấm **Thêm từ khóa mới**.
4. Nhập từ khóa đặc trưng, ví dụ `thalesgroup-cert`.
5. Lưu lại.
6. Xem bảng cảnh báo, lọc **Nguồn → Luồng chứng chỉ công khai**.

Ví dụ `thalesgroup-cert` đã được thêm. Kết quả phụ thuộc vào chứng chỉ thực sự xuất hiện trong luồng đang theo dõi; có thể chưa có kết quả ngay.

Từ khóa quá ngắn hoặc quá phổ biến thường tạo nhiều mục không liên quan. Nên ưu tiên chuỗi có tính nhận diện cao.

### 7.2. Nguy cơ chiếm tên miền con

Chức năng này tìm dấu hiệu tên miền con còn trỏ tới một dịch vụ không còn được sử dụng hoặc cấu hình có thể bị bỏ quên.

1. Thêm tên miền gốc vào **Tên miền gốc cần bảo vệ**.
2. Dùng nút có biểu tượng liên kết ở dòng tên miền để xem các tên miền con được theo dõi.
3. Xem đích CNAME, nhà cung cấp dịch vụ, lần kiểm tra gần nhất và trạng thái.
4. Kiểm tra lại cấu hình thực tế trước khi đánh giá nguy cơ.

Nút **Quét ngay** hiện chạy dnstwist. Theo dõi chứng chỉ và kiểm tra lại nguy cơ chiếm tên miền con có các tác vụ riêng.

## 8. Giám sát thay đổi website

**Đường dẫn:** http://192.168.201.128:9002/#/website_monitoring

### Mục đích

Lưu dữ liệu của một website ở lần kiểm tra đầu, rồi so sánh với những lần tiếp theo để tìm thay đổi.

### Cách thêm

1. Mở **Giám sát website**.
2. Hiện bảng **Website đáng ngờ đang theo dõi** nếu đang bị ẩn.
3. Bấm nút thêm tên miền/website.
4. Nhập tên miền của website.
5. Điền mã phiếu để dễ tìm lại nếu cần.
6. Bật các loại theo dõi phù hợp.
7. Lưu lại và chờ khởi tạo dữ liệu ban đầu.

| Tùy chọn | Theo dõi điều gì? |
|---|---|
| Theo dõi IP | Thay đổi địa chỉ IP/hạ tầng lưu trữ |
| Theo dõi nội dung website | Thay đổi nội dung thông qua so sánh dấu vân tay nội dung |
| Theo dõi máy chủ thư | Thay đổi bản ghi MX hoặc thông tin máy chủ thư |

Theo dõi máy chủ thư là theo dõi DNS/hạ tầng mail, không đọc nội dung hộp thư.

### Xem dữ liệu và cảnh báo

- Bấm **Thông tin kỹ thuật** để xem dữ liệu hiện tại.
- Bấm dòng tên miền để xem cảnh báo liên quan.
- Bấm biểu tượng sửa để đổi loại theo dõi hoặc thời điểm kết thúc.
- So sánh dữ liệu cũ/mới trong cảnh báo và ghi nhận việc xử lý.

Ví dụ đã thêm:

| Website | Mã phiếu | Mục đích thực hành |
|---|---|---|
| `www.python.org` | `DEMO-PYTHON` | Xem dữ liệu ban đầu và theo dõi thay đổi |
| `www.mozilla.org` | `DEMO-MOZILLA` | Xem dữ liệu ban đầu và theo dõi thay đổi |
| `example.net` | `DEMO-EXAMPLE` | Ví dụ từ quy trình phát hiện tên miền trước đó |

Python/Mozilla đều trả HTTP 200 khi kiểm tra và đã có mốc dữ liệu ban đầu. Chúng được thêm làm mẫu thao tác, không phải kết luận là website độc hại.

Một website vừa thêm có thể chưa có cảnh báo thay đổi vì chưa có lần so sánh tiếp theo hoặc chưa có thay đổi thật.

### Các cờ công việc xử lý

- **Yêu cầu gỡ bỏ:** ghi nhận tình trạng xử lý gỡ bỏ.
- **Bộ phận pháp lý:** ghi nhận việc có bộ phận pháp lý tham gia.
- **Yêu cầu chặn:** ghi nhận tình trạng yêu cầu chặn.

Các cờ này phục vụ quản lý công việc. Đánh dấu một cờ không tự chặn website trên máy tính hoặc tự gửi yêu cầu pháp lý. Watcher còn có chức năng theo dõi tình trạng vụ việc UDRP liên quan tên miền khi được thiết lập phù hợp.

## 9. Theo dõi tin bảo mật bằng RSS và từ khóa

**Đường dẫn cấu hình:** http://192.168.201.128:9002/#/cyber_watch

### 9.1. Thêm từ khóa theo dõi bài viết

1. Mở **Theo dõi an ninh mạng → Từ khóa theo dõi**.
2. Bấm **Thêm từ khóa**.
3. Nhập tên sản phẩm, công nghệ hoặc chủ đề bạn quan tâm.
4. Lưu lại.
5. Sau khi có dữ liệu, bấm dòng từ khóa để mở các bài viết gốc liên quan.

Các ví dụ đang có:

`Microsoft`, `Windows`, `Fortinet`, `Cisco`, `Chrome`, `ransomware`, `lừa đảo`.

Nếu mới bắt đầu, hãy bấm **lừa đảo** để xem bài tiếng Việt từ VnExpress, hoặc bấm **Windows** để xem nhóm bài về Windows.

### 9.1a. Tìm nguồn RSS và thu thập liên tục (cập nhật 02/12/2026)

Bản máy ảo bật **Thu thập liên tục**: kết thúc công việc ở lượt hiện tại là bắt đầu lượt tiếp theo ngay, không chờ 30 phút. Dịch vụ và máy ảo phải đang chạy và có Internet.

Mỗi vòng thực hiện:

1. Nhập nguồn báo cáo tên miền phishing công khai, giữ tên nguồn và thời điểm ghi nhận.
2. Tìm website qua SearxNG với các truy vấn tin bảo mật, RSS tiếng Việt/quốc tế và từ khóa đang theo dõi; truy vấn luân phiên qua từng lượt.
3. Đọc các trang trong danh sách khám phá, lần theo liên kết RSS/Atom công khai. Danh sách trang khám phá được lưu trong MySQL và luân phiên để tiếp tục mở rộng.
4. Kiểm tra RSS hợp lệ trước khi thêm vào **Nguồn dữ liệu**. Mỗi nguồn tự tìm lưu **Tìm thấy từ** và truy vấn tương ứng để đối chiếu nguồn gốc.
5. Đọc bài RSS và ghép với từ khóa. Xong lượt sẽ quay lại bước 1 ngay.

Bộ nguồn cố định chỉ hỗ trợ khởi đầu, không phải giới hạn của chức năng tìm nguồn mới. Hệ thống sử dụng nhiều nhà xuất bản nhưng không bảo đảm kết quả hoàn toàn khách quan hoặc bao phủ toàn bộ Internet; cần đọc nguồn gốc, so sánh các nguồn và nhận biết thiên lệch của công cụ tìm kiếm.

- Mỗi lượt khám phá đọc tối đa 10 trang, kiểm tra tối đa 8 URL RSS mới; lượt sau tiếp tục với các trang khác. Chỉ lấy nguồn HTTP/HTTPS công khai, không theo chuyển hướng vào địa chỉ mạng riêng.
- Tải song song tối đa 4 RSS, đọc tối đa 200 mục gần nhất mỗi feed; không tự tải toàn bộ lịch sử bài báo.
- Từ khóa mới tự vào hàng đợi; vẫn có **Quét ngay** và **Quét tất cả từ khóa**. Một lượt thủ công đã chạy sẽ hoàn tất trước lượt liên tục đang chờ cùng hàng đợi.
- Kết quả không đếm lại URL đã liên kết với cùng từ khóa. Một bài khớp hai từ khóa tính hai lượt khớp.
- Bấm dòng từ khóa để mở danh sách bài gốc. **0 bài mới** có thể là không khớp hoặc bài đã được lưu.
- Màn hình **Thu thập liên tục** hiện bước đang chạy, lượt đã hoàn tất, số nguồn đã lưu và số nguồn tự tìm được. Giao diện lấy trạng thái mới mỗi 5 giây.
- Hệ thống chỉ chờ khi cần chờ tác vụ đang chạy, hàng đợi đầy, không có đối tượng hoặc gặp lỗi kết nối. Không có khoảng nghỉ cố định giữa hai lượt khỏe mạnh. Khi lỗi, có thời gian thử lại tăng dần tối đa 60 giây để tránh vòng lặp lỗi làm quá tải.
- Quét RSS và tìm nguồn không cần OpenAI key. Tóm tắt AI được cấu hình riêng.

### 9.1b. Tên miền bị nguồn công khai báo cáo phishing

Vào **Theo dõi tên miền đáng ngờ**, xem bảng **Tên miền bị báo cáo phishing / giả mạo** phía trên các bảng cũ.

- Nguồn nhập: OpenPhish Community và Phishing Army. Mỗi báo cáo lưu tên miền chính xác (không tự quy về tên miền cha), nguồn, bằng chứng URL nếu có, lần đầu/gần nhất ghi nhận và trạng thái đánh giá.
- Báo cáo mới ở trạng thái **Nghi ngờ**, không tự kết luận đã xác nhận giả mạo. Có thể chuyển trạng thái sau khi xác minh; lần đồng bộ sau không ghi đè đánh giá/ghi chú của bạn.
- Dùng bộ lọc tên miền, nguồn, trạng thái; dữ liệu phân trang tại máy chủ và tự cập nhật mỗi 5 giây.
- Bấm **Thêm tên miền nghi giả mạo** để lưu báo cáo thủ công kèm ghi chú. Chức năng này khác **Thêm tên miền gốc** dùng cho tên miền chính thức cần bảo vệ.
- Tên miền/URL nghi ngờ được hiển thị dạng văn bản, không tự mở và không tự truy cập website được báo cáo.
- Nếu không còn thấy trong bản nguồn mới nhất, bản ghi vẫn được giữ làm lịch sử; việc biến mất không tự chứng minh đã an toàn.
- OpenPhish Community công bố mỗi 12 giờ; chạy vòng lặp liên tục không làm nguồn bên ngoài có dữ liệu mới sớm hơn. Hệ thống gửi điều kiện ETag/Last-Modified và không nhập lại bản nguồn chưa thay đổi.
- Các tên miền gốc cần bảo vệ cũng được quét dnstwist nối tiếp, hết danh sách quay lại đầu ngay. Nút **Quét ngay** dùng cùng hàng đợi để tránh chạy hai tác vụ trùng tên miền.

### 9.2. Hiểu mức độ xuất hiện

| Mức hiển thị | Ý nghĩa theo số lần xuất hiện |
|---|---|
| Chú ý / Warm | Ít lần xuất hiện |
| Đáng chú ý / Hot | Từ 3 lần xuất hiện |
| Rất đáng chú ý / Super Hot | Từ 10 lần xuất hiện |

Đây là mức độ xuất hiện của từ khóa trong dữ liệu thu thập, không phải điểm nghiêm trọng của một lỗ hổng. Một bài viết có thể khớp nhiều từ khóa.

### 9.3. Quản lý nguồn RSS

1. Trong cùng trang, mở bảng **Nguồn dữ liệu / Nguồn RSS**.
2. Bấm **Thêm nguồn**.
3. Nhập URL của nguồn RSS, thông tin quốc gia và mức tin cậy nếu cần.
4. Lưu lại.
5. Xem mã trạng thái và lần kiểm tra gần nhất để biết nguồn có được đọc thành công hay không.

Các nguồn thật dùng trong ví dụ:

| Nguồn | URL |
|---|---|
| Khoa học công nghệ – VnExpress | https://vnexpress.net/rss/so-hoa.rss |
| Microsoft Security Update Guide | https://api.msrc.microsoft.com/update-guide/rss |
| CERT-FR | https://www.cert.ssi.gouv.fr/feed/ |
| Cisco Talos | https://blog.talosintelligence.com/rss/ |

### 9.4. Từ loại trừ

Bảng **Từ loại trừ** dùng để giảm những từ quá chung trong phần phát hiện xu hướng. Thêm từ loại trừ sẽ ảnh hưởng đến việc nhận diện từ nổi bật, nên hãy dùng cho các từ gây nhiễu trong dữ liệu của bạn.

## 10. Theo dõi lỗ hổng CVE

### Mục đích

Tìm thông báo lỗ hổng có nhắc tới sản phẩm hoặc từ khóa bạn quan tâm.

### Thêm quy tắc

1. Mở **Theo dõi an ninh mạng → Quy tắc theo dõi**.
2. Bấm **Thêm quy tắc**.
3. Đặt tên dễ nhớ, ví dụ `Theo dõi sản phẩm đang sử dụng`.
4. Nhập từ khóa, phân cách bằng dấu phẩy, ví dụ `Microsoft, Windows, Chrome`.
5. Chọn phạm vi **Chỉ CVE**.
6. Nếu cần, nhập các chuỗi ngoại lệ để bỏ qua những kết quả không phù hợp.
7. Giữ quy tắc ở trạng thái hoạt động và lưu lại.

Một trong các từ khóa khớp là đủ tạo kết quả. Tìm kiếm không phân biệt chữ hoa/chữ thường. Nếu chuỗi ngoại lệ xuất hiện trong các trường được kiểm tra, kết quả có thể bị bỏ qua.

### Xem kết quả

1. Về **Trang chủ** bằng cách bấm logo Watcher.
2. Hiện bảng **Lỗ hổng CVE**.
3. Chọn **Kết quả khớp quy tắc của tôi** để xem mục liên quan đến quy tắc.
4. Chọn **Tất cả CVE** nếu muốn xem toàn bộ bản ghi đã thu thập.
5. Mở chi tiết mã để đọc mô tả, điểm CVSS/mức nghiêm trọng nếu nguồn cung cấp và liên kết tham khảo.

### Ví dụ đã thêm

| Tên quy tắc | Từ khóa |
|---|---|
| `DEMO - Microsoft và trình duyệt` | Microsoft, Windows, Chrome, Firefox |
| `DEMO - ImageMagick và Ruby` | ImageMagick, ruby-magick |

Quy tắc ImageMagick/Ruby đã tạo hai lượt khớp cho **cùng một CVE thật**, `CVE-2023-5349`, vì cả hai từ khóa xuất hiện trong mô tả. Hai lượt khớp không có nghĩa là hai lỗ hổng khác nhau.

Để đánh giá ảnh hưởng, hãy đối chiếu tên sản phẩm, phiên bản và thông tin từ nhà cung cấp với hệ thống bạn thực sự dùng. Một mã CVE nhắc tới sản phẩm không tự chứng minh máy của bạn đang bị ảnh hưởng.

## 11. Theo dõi báo cáo ransomware

### Mục đích

Theo dõi các bản ghi về tổ chức, lĩnh vực, quốc gia hoặc nhóm tấn công được nguồn dữ liệu ransomware công khai đề cập.

### Thêm quy tắc

1. Mở **Theo dõi an ninh mạng → Quy tắc theo dõi**.
2. Bấm **Thêm quy tắc**.
3. Nhập tên quy tắc và các từ khóa.
4. Chọn **Chỉ mã độc tống tiền / Ransomware only**.
5. Lưu và để quy tắc hoạt động.

Ví dụ đã thêm: **DEMO - Ransomware ngành y tế và giáo dục**, với các từ:

```text
healthcare, hospital, education, university, school
```

### Xem kết quả

1. Về **Trang chủ**.
2. Hiện bảng **Nạn nhân mã độc tống tiền**.
3. Chọn phần kết quả khớp quy tắc hoặc danh sách tất cả.
4. Xem tên bản ghi, nhóm liên quan, lĩnh vực, quốc gia và nguồn cung cấp.

Lượt đối chiếu ví dụ tạo **17 lượt khớp từ khóa trên 14 bản ghi nguồn**. Một bản ghi có thể khớp nhiều từ khóa. Đây là thông tin do nguồn bên ngoài tổng hợp, cần xác minh trước khi kết luận một tổ chức thực sự bị tấn công.

## 12. Tìm dấu hiệu rò rỉ thông tin

**Đường dẫn:** http://192.168.201.128:9002/#/data_leak

### Mục đích

Tìm các trang công khai khớp một cụm từ hoặc mẫu bạn đặt, giúp kiểm tra tên tổ chức, tên dự án hoặc nội dung liên quan có xuất hiện ở đâu.

### Thêm mẫu tìm kiếm

1. Mở **Rò rỉ thông tin → Mẫu tìm kiếm**.
2. Bấm **Thêm mẫu tìm kiếm**.
3. Nhập cụm từ đặc trưng.
4. Để **Dùng biểu thức chính quy** tắt khi tìm từ/cụm từ thông thường.
5. Lưu lại và xem bảng **Cảnh báo** sau khi thu thập.

### Đọc và xử lý kết quả

1. Xem mẫu tìm kiếm đã khớp và tên nguồn.
2. Bấm **Liên kết** để mở URL gốc.
3. Đọc ngữ cảnh để phân biệt tài liệu được công bố, bài học, kho mã nguồn công khai và nội dung cần xử lý.
4. Với cảnh báo đã xử lý hoặc không còn cần xem ở bảng chính, bấm **Tắt**.
5. Xem lại trong **Cảnh báo đã lưu trữ** khi cần.

Hai mẫu thật đang có:

| Mẫu | Kết quả tại lần kiểm tra ban đầu |
|---|---|
| `thalesgroup-cert/Watcher` | 1 URL GitHub của chính dự án Watcher |
| `OWASP Juice Shop` | 63 URL công khai khớp tên dự án |

Các ví dụ này dùng để hiểu cơ chế tìm kiếm. Chúng không chứng minh các dự án đã bị rò rỉ. SearxNG tìm qua các nguồn được cấu hình; khả năng tìm kiếm phụ thuộc nguồn và không bảo đảm bao phủ toàn bộ Internet.

Biểu thức chính quy là tính năng nâng cao. Việc xử lý mẫu còn phụ thuộc luồng dữ liệu và công cụ tìm kiếm phía sau; nên bắt đầu bằng cụm từ thông thường.

Riêng thu thập Pastebin yêu cầu tài khoản Pro và whitelist IP. Cấu hình tìm kiếm công khai đang dùng SearxNG độc lập với điều kiện này.

## 13. Tóm tắt AI và cấu hình OpenAI

### 13.1. Tóm tắt AI làm gì?

AI hỗ trợ viết tóm tắt các thông tin/bài viết đã thu thập, tạo báo cáo tuần, tin khẩn và tóm tắt theo từ khóa.

Đổi ngôn ngữ giao diện sang Tiếng Việt không tự dịch toàn bộ bài gốc hoặc mọi nội dung AI. Khi đọc tóm tắt, vẫn nên mở nguồn gốc để đối chiếu thông tin quan trọng.

### 13.2. Xem tóm tắt theo từ khóa

1. Mở **Trang chủ**.
2. Chọn một từ khóa trong danh sách/đám mây từ khóa.
3. Xem bảng **Nguồn và tóm tắt**.
4. Bên bài viết liên quan có các đường dẫn để mở nội dung gốc.
5. Bấm **Tạo lại** khi cần và khi nút cho phép sử dụng.

Nút Tạo lại có thể bị vô hiệu hóa trong lúc xử lý hoặc thời gian chờ giữa các lần tạo. Thời gian chờ được quản trị viên cấu hình trong hồ sơ/cài đặt tương ứng.

### 13.3. Cấu hình OpenAI trên bản máy ảo này

File môi trường đang dùng cho Compose là:

```text
/home/giabaovip/Linux_Final_V2/Watcher/.env.vm
```

Đã chuẩn bị các biến sau:

```dotenv
OPENAI_API_KEY=
OPENAI_MODEL=openai/gpt-5
OPENAI_BASE_URL=https://api.openai.com/v1
DEFAULT_LLM_PROVIDER=openai
```

1. Mở `.env.vm` bằng trình soạn thảo.
2. Điền key thật sau `OPENAI_API_KEY=` rồi lưu file.
3. Từ thư mục dự án, tạo lại container để nạp biến môi trường mới:

```bash
cd /home/giabaovip/Linux_Final_V2/Watcher
sudo docker compose --env-file .env.vm -f compose.vm.yml up -d --no-deps --force-recreate watcher
```

4. Chờ ứng dụng khởi động.
5. Mở **Kết nối dịch vụ → OpenAI → Kiểm tra**.
6. Nếu có nhiều nhà cung cấp, chọn OpenAI làm mô hình/nhà cung cấp mặc định trên trang kết nối khi cần.
7. Khi kiểm tra thành công, quay lại tóm tắt và bấm **Tạo lại**.

Watcher dùng LiteLLM nên cấu hình model có tiền tố `openai/`. Tên model trên OpenAI là `gpt-5`. Khả năng sử dụng thực tế còn phụ thuộc quyền truy cập model của key.

**Lệnh `restart` đơn thuần không nạp lại biến môi trường đã sửa.** Với thay đổi `.env.vm`, dùng lệnh tạo lại container ở trên.

### 13.4. Khi sửa file nhưng giao diện kết nối vẫn hiện giá trị cũ

Các trường từng được lưu trong **Kết nối dịch vụ** có thể ghi đè cấu hình từ file. Dùng nút đặt lại trường tương ứng để đọc lại giá trị từ môi trường, hoặc chỉnh trực tiếp trong trang kết nối.

Trong lần kiểm tra trước khi điền key, cấu hình OpenAI chưa đủ và mô hình dự phòng trên máy cũng không tải được. Việc chuẩn bị file môi trường không tự xác nhận đã tạo tóm tắt thành công; cần kiểm tra bằng key thật sau khi áp dụng.

## 14. Thống kê, biểu đồ và bản đồ

Trang chủ và từng chức năng có những bảng thống kê riêng:

- Tổng cảnh báo, mục mới và đối tượng đang theo dõi.
- Biểu đồ hoạt động theo thời gian.
- Đám mây từ khóa: kích thước chữ giúp nhìn nhanh mức độ xuất hiện.
- Danh sách từ khóa và liên kết bài viết.
- Bản đồ phân bố nguồn tin và các lớp dữ liệu được hỗ trợ.
- Phân bố nguồn phát hiện, trạng thái, lĩnh vực, nhóm hoặc quốc gia tùy chức năng.

Các số liệu phản ánh dữ liệu mà Watcher đã thu thập. Ví dụ, nhiều bài có từ Windows nghĩa là Windows được nhắc đến nhiều trong nguồn đang đọc, không có nghĩa máy Windows của bạn bị tấn công nhiều lần.

Nếu một biểu đồ trống, kiểm tra nguồn dữ liệu, bộ lọc, thời gian thu thập và bảng liên quan. Phần trích xuất từ khóa tự động có thể phụ thuộc mô hình; từ khóa RSS do bạn thêm thủ công có luồng theo dõi riêng.

## 15. Bộ lọc, phân trang và thao tác hàng loạt

### Bộ lọc

1. Bấm **Hiện bộ lọc**.
2. Chọn nguồn, trạng thái, tên miền, từ khóa hoặc khoảng thời gian tùy bảng.
3. Xem danh sách sau khi lọc.
4. Dùng **Lưu bộ lọc** nếu muốn dùng lại.
5. Dùng **Khôi phục mặc định / Xóa mọi bộ lọc** để xem lại phạm vi ban đầu.

Một bộ lọc từ lần trước có thể làm bạn tưởng dữ liệu đã biến mất. Kiểm tra cả trạng thái và khoảng thời gian, không chỉ ô tìm kiếm.

### Phân trang

- Dùng **Trước**, **Tiếp** hoặc số trang để di chuyển.
- Đổi **Số mục mỗi trang** để hiện nhiều/ít dòng.
- Chế độ **Tự điều chỉnh** dựa vào kích thước bảng; có thể chỉ hiển thị một vài dòng.

### Thêm hàng loạt

Ở những biểu mẫu có hỗ trợ:

1. Mở biểu mẫu thêm mới.
2. Bật **Mỗi mục một dòng**.
3. Dán danh sách, mỗi tên miền/từ khóa một dòng.
4. Bấm **Xem trước** để xem cách các dòng được nhận diện.
5. Xác nhận thêm và đọc bảng tổng kết: thành công, bỏ qua hoặc lỗi.

### Sửa hoặc xuất hàng loạt

1. Đánh dấu ô chọn ở các dòng cần xử lý.
2. Chọn thao tác trên thanh công cụ xuất hiện.
3. Đọc phạm vi thay đổi và xác nhận.
4. Xem tổng kết để biết có dòng nào chưa xử lý được.

Các thao tác có sẵn phụ thuộc từng bảng và quyền tài khoản.

## 16. Lịch sử, trạng thái và lưu trữ cảnh báo

### Trạng thái cảnh báo DNS

| Trạng thái | Khi nào dùng? |
|---|---|
| Chờ đánh giá / Pending | Mục mới, chưa xem xét |
| Nghi ngờ / Suspected | Có dấu hiệu cần điều tra tiếp |
| Đã xác nhận / Confirmed | Bạn đã có căn cứ xác nhận vấn đề |
| Đã xử lý / Resolved | Công việc liên quan đã hoàn tất |
| Cảnh báo nhầm / False Positive | Đã kiểm tra và xác định không phải mối đe dọa trong ngữ cảnh này |

Đổi trạng thái để ghi nhận đánh giá của người xử lý, kèm ghi chú khi có thể. Một trạng thái do người dùng chọn không tự làm thay đổi website hoặc tên miền bên ngoài.

### Lịch sử

Bấm biểu tượng đồng hồ/**Lịch sử** ở một dòng để xem các thao tác được ghi nhận, thời điểm và người thực hiện. Những thay đổi qua API/giao diện có thể được ghi vào lịch sử tùy loại đối tượng.

### Lưu trữ

Một số chức năng cho phép lưu trữ hoặc tắt cảnh báo để danh sách đang mở dễ theo dõi hơn. Có thể xem lại trong **Cảnh báo đã lưu trữ** và bật/khôi phục theo các nút của bảng.

## 17. Thông báo và kết nối MISP/TheHive

**Đường dẫn:** http://192.168.201.128:9002/#/connectors

### Các kết nối có sẵn

| Nhóm | Mục đích |
|---|---|
| OpenAI và các nhà cung cấp LLM khác | Tạo nội dung AI |
| SMTP Email, Slack, Citadel | Gửi thông báo đến người nhận/kênh đã thiết lập |
| MISP | Xuất thông tin/IOC để quản lý và chia sẻ tình báo mối đe dọa |
| TheHive | Tích hợp luồng cảnh báo và xử lý sự cố |
| SearxNG | Tìm kiếm nội dung công khai |
| CertStream | Theo dõi luồng chứng chỉ |
| Nguồn CVE/ransomware | Cung cấp dữ liệu cho Theo dõi an ninh mạng |
| LDAP, OIDC/SSO | Kết nối hệ thống đăng nhập của tổ chức |

### Quy trình thiết lập chung

1. Đăng nhập tài khoản quản trị và mở **Kết nối dịch vụ**.
2. Tìm dịch vụ cần dùng.
3. Điền URL, khóa hoặc thông tin cần thiết của dịch vụ đó.
4. Lưu và bấm **Kiểm tra**.
5. Với thông báo, cấu hình người nhận/đăng ký thông báo của chức năng cần theo dõi trong phần quản trị tương ứng.
6. Với xuất dữ liệu, quay lại dòng cảnh báo, chọn **Xuất** và đích đến.

Chỉ cấu hình được URL/key chưa có nghĩa mọi luồng thông báo đã có người nhận. Kiểm tra cả kết nối và phần đăng ký thông báo.

### Xuất từ cảnh báo

Tùy loại bản ghi và quyền, nút **Xuất** có thể cho chọn:

- Sang **Giám sát website** để tiếp tục theo dõi thay đổi.
- Sang **Tên miền hợp lệ** sau khi đã xác minh.
- Sang **MISP** khi dịch vụ đã được cấu hình.

Đọc phần thông tin sau khi xuất trong hộp thoại. Một số luồng có thể lưu trữ cảnh báo hoặc chuyển đối tượng ra khỏi danh sách theo dõi hiện tại.

## 18. Tài khoản, phân quyền và tùy chỉnh giao diện

### Hồ sơ cá nhân

Mở menu tài khoản ở góc trên → **Hồ sơ của tôi**. Tùy quyền và phiên bản, bạn có thể chỉnh:

- Giao diện sáng/tối và chủ đề màu.
- Kích thước hiển thị.
- Màu ảnh đại diện.
- Hiệu ứng hiển thị nội dung AI.
- Bố cục các trang chức năng.

### Bố cục bảng

- Bấm nút tên bảng trên thanh công cụ để hiện/ẩn.
- Kéo tay nắm ở tiêu đề bảng để di chuyển.
- Kéo góc bảng để đổi kích thước.
- Dùng nút thu gọn/mở rộng ở tiêu đề.
- Dùng bố cục mẫu hoặc lưu bố cục riêng trong phần hồ sơ.

### Quản trị người dùng

Vào http://192.168.201.128:9002/admin/ để quản lý tài khoản, nhóm và quyền. Trang này có thể yêu cầu đăng nhập riêng bằng tài khoản quản trị.

Bản cài đặt có tài khoản `admin` và các nhóm phân tích được tạo khi khởi tạo dữ liệu. Cấp quyền phù hợp với việc người dùng cần xem, thêm, sửa hay xóa.

Nút **Quét ngay** yêu cầu quyền sửa đối tượng tên miền theo dõi. Trang **Kết nối dịch vụ** yêu cầu quyền quản trị cao nhất. Chọn LDAP hoặc SSO/OIDC cần thiết lập nhà cung cấp danh tính riêng của tổ chức.

## 19. API của Watcher

| Mục | Địa chỉ |
|---|---|
| Tài liệu tương tác | http://192.168.201.128:9002/api/docs/ |
| Lược đồ OpenAPI | http://192.168.201.128:9002/api/schema/ |

API phù hợp khi muốn kết nối Watcher với công cụ hoặc quy trình khác. Tài liệu hiển thị các đường dẫn, phương thức và dữ liệu đầu vào/đầu ra.

Nhiều endpoint yêu cầu xác thực và quyền tương ứng. Trong bản này, API dùng token Knox; các yêu cầu đã xác thực sử dụng header dạng `Authorization: Token ...`.

Người mới có thể dùng giao diện web trước. Thao tác ghi dữ liệu qua API có thể tạo, sửa hoặc xóa bản ghi tương tự thao tác trên giao diện.

## 20. Các ví dụ thật đã thêm

Đây là danh sách thực hành từ quá trình thiết lập. Kết quả và số lượng tiếp tục thay đổi khi chương trình thu thập thêm.

| Nhóm | Ví dụ | Xem ở đâu? |
|---|---|---|
| Tên miền cần tìm biến thể | `vnexpress.net`, `viettel.com.vn`, `fpt.com.vn`, `vng.com.vn`, `google.com`, `microsoft.com`, `apple.com`, `github.com`, `example.com`; `netflix.com` được người dùng thêm sau đó | Tên miền gốc cần bảo vệ |
| Từ khóa chứng chỉ | `thalesgroup-cert` | Từ khóa thương hiệu cần theo dõi |
| Website | `www.python.org`, `www.mozilla.org`, `example.net` | Giám sát website |
| Tên miền hợp lệ tham khảo | `python.org`, `mozilla.org` và các tên miền công khai đã thêm trước | Tên miền hợp lệ |
| Từ khóa RSS | Microsoft, Windows, Fortinet, Cisco, Chrome, ransomware, lừa đảo | Theo dõi an ninh mạng → Từ khóa theo dõi |
| Quy tắc CVE | Microsoft và trình duyệt; ImageMagick và Ruby | Quy tắc theo dõi |
| Quy tắc ransomware | Y tế và giáo dục | Quy tắc theo dõi |
| Mẫu tìm kiếm | `thalesgroup-cert/Watcher`, `OWASP Juice Shop` | Rò rỉ thông tin → Mẫu tìm kiếm |

Các mục có tiền tố `DEMO -` hoặc mã phiếu `DEMO-*` giúp nhận biết ví dụ. Các từ khóa tìm kiếm phải giữ nội dung thật cần tìm, nên không được thêm tiền tố DEMO vào chính cụm từ tìm kiếm.

Hai file đối chiếu tại thư mục dự án:

- `monitoring-examples.json`: các cấu hình ví dụ đã thêm trong đợt bổ sung tính năng.
- `monitoring-examples-results.json`: kết quả kiểm tra ở thời điểm xuất file.

Đây là dữ liệu tham khảo công khai, không mặc nhiên là tài sản của người dùng máy ảo và không mặc nhiên là mối đe dọa đối với máy ảo.

## 21. Bài thực hành cho người mới

### Bài 1: Đọc một tin tiếng Việt

1. Vào **Theo dõi an ninh mạng**.
2. Hiện bảng **Từ khóa theo dõi**.
3. Tìm `lừa đảo`; dùng phân trang nếu chưa thấy.
4. Bấm dòng từ khóa.
5. Mở bài VnExpress trong danh sách nguồn.

**Bạn học được:** thêm từ khóa sẽ giúp tập hợp các bài viết liên quan.

### Bài 2: Quét một tên miền đã có sẵn

1. Vào **Theo dõi tên miền đáng ngờ**.
2. Tìm `netflix.com` hoặc `example.com` trong bảng tên miền gốc.
3. Bấm **Quét ngay** và chờ hoàn tất.
4. Bấm **Xem kết quả**.
5. Đọc tên miền, nguồn, cách biến đổi và trạng thái.

**Bạn học được:** quét tìm tên miền gần giống tạo danh sách cần đánh giá; quét lại có thể không có cảnh báo mới.

### Bài 3: Xem một CVE khớp quy tắc

1. Vào **Trang chủ → Lỗ hổng CVE**.
2. Chọn **Kết quả khớp quy tắc của tôi** trong đúng bảng CVE.
3. Tìm `CVE-2023-5349`.
4. Đọc từ khóa đã khớp và mở tài liệu tham khảo.
5. Quay lại **Theo dõi an ninh mạng → Quy tắc theo dõi** để xem quy tắc ImageMagick/Ruby.

**Bạn học được:** quy tắc liên kết sản phẩm quan tâm với bản ghi lỗ hổng.

### Bài 4: Phân biệt kết quả công khai và thông tin rò rỉ

1. Vào **Rò rỉ thông tin**.
2. Xem mẫu `thalesgroup-cert/Watcher`.
3. Trong cảnh báo tương ứng, bấm **Liên kết**.
4. Bạn sẽ thấy kho mã nguồn công khai của dự án.

**Bạn học được:** một kết quả khớp có thể hoàn toàn hợp lệ; cần đọc ngữ cảnh trước khi đánh giá.

### Bài 5: Xem dữ liệu website ban đầu

1. Vào **Giám sát website** và hiện bảng danh sách.
2. Tìm `www.python.org`, mã phiếu `DEMO-PYTHON`.
3. Mở thông tin kỹ thuật để xem dữ liệu hiện tại.
4. Xem cảnh báo liên quan nếu đã có thay đổi.

**Bạn học được:** giám sát website cần dữ liệu ban đầu và ít nhất một lần kiểm tra tiếp theo để so sánh.

## 22. Lịch chạy tự động

Lịch dưới đây được đối chiếu với mã nguồn của bản đang cài. Thời gian hoàn thành còn phụ thuộc số lượng đối tượng, kết nối mạng và phản hồi từ nguồn ngoài.

| Công việc | Lịch cấu hình |
|---|---|
| Tìm kiếm công khai qua Data Leak | Mỗi 5 phút |
| Kiểm tra website | Mỗi 15 phút |
| Tìm nguồn RSS mới, thu thập RSS và báo cáo phishing | Liên tục, xong lượt chạy tiếp ngay |
| Thu thập CVE/ransomware | Theo chu kỳ 30 phút |
| Quét biến thể tên miền dnstwist | Liên tục qua danh sách tên miền cần bảo vệ |
| Tác vụ theo dõi chứng chỉ | Được khởi chạy theo lịch mỗi giờ |
| Kiểm tra lại nguy cơ chiếm tên miền con | Mỗi 6 giờ |
| Kiểm tra SSL cho các đối tượng được quản lý | Mỗi 6 giờ |
| Báo cáo AI hằng tuần | Theo ngày/giờ cấu hình và khi có mô hình hoạt động |

**Quét ngay** bắt đầu một lượt dnstwist thủ công, không phải chờ lượt tự động hai giờ. Mỗi lượt vẫn cần thời gian tra cứu DNS.

Các tác vụ định kỳ chạy cùng dịch vụ Watcher. Cần giữ máy ảo và Docker hoạt động để tiếp tục thu thập.

## 23. Xử lý lỗi thường gặp

| Hiện tượng | Kiểm tra/cách xử lý |
|---|---|
| Trang không có bảng nào | Bấm nút tên bảng trên thanh công cụ để hiện lại |
| Chỉ thấy một vài dòng | Chuyển trang hoặc đổi Số mục mỗi trang |
| Có dữ liệu nhưng tìm không thấy | Xóa bộ lọc, kiểm tra khoảng ngày và trạng thái |
| Không thấy nút Quét ngay | Ctrl+F5 và kiểm tra quyền sửa tên miền theo dõi |
| Quét không có cảnh báo mới | Xem tổng cảnh báo; các mục có thể đã được ghi nhận từ trước |
| Website vừa thêm chưa có cảnh báo thay đổi | Chờ khởi tạo và lần kiểm tra sau; xem dữ liệu ban đầu trước |
| Từ khóa RSS chưa có bài | Kiểm tra nguồn có hoạt động, từ khóa có phù hợp và tác vụ đã hoàn tất hay chưa |
| Tóm tắt AI thất bại | Kiểm tra key, model, URL, nhà cung cấp mặc định và kết quả Kiểm tra trong Kết nối dịch vụ |
| Sửa `.env.vm` nhưng ứng dụng vẫn dùng giá trị cũ | Tạo lại container; kiểm tra các giá trị ghi đè trong Kết nối dịch vụ |
| Không lấy được dữ liệu Pastebin | Kiểm tra điều kiện tài khoản Pro và whitelist IP |
| Không thấy số liệu mới ngay sau khi chuyển trang | Chờ tải dữ liệu, kiểm tra bộ lọc hoặc tải lại trang |
| Từ máy thật không truy cập được | Kiểm tra IP máy ảo, mạng, cổng 9002, ALLOWED_HOSTS và trạng thái Docker |

Nếu cần kiểm tra sâu hơn, xem log theo hướng dẫn ở mục tiếp theo.

## 24. Các lệnh vận hành trên máy ảo

Chạy trong thư mục:

```bash
cd /home/giabaovip/Linux_Final_V2/Watcher
```

### Khởi động

```bash
sudo docker compose --env-file .env.vm -f compose.vm.yml up -d
```

### Xem trạng thái

```bash
sudo docker compose --env-file .env.vm -f compose.vm.yml ps
```

### Xem log Watcher

```bash
sudo docker compose --env-file .env.vm -f compose.vm.yml logs --tail=100 -f watcher
```

Nhấn **Ctrl+C** để dừng theo dõi log; ứng dụng vẫn chạy nền.

### Khởi động lại tiến trình ứng dụng

```bash
sudo docker compose --env-file .env.vm -f compose.vm.yml restart watcher
```

### Áp dụng thay đổi biến môi trường

```bash
sudo docker compose --env-file .env.vm -f compose.vm.yml up -d --no-deps --force-recreate watcher
```

Thực hiện khi không cần giữ một lượt quét thủ công đang chạy. Khởi động lại/tạo lại dịch vụ sẽ xóa trạng thái tiến độ của lượt đó; các cảnh báo đã lưu vẫn được giữ.

### Dừng hệ thống, giữ dữ liệu

```bash
sudo docker compose --env-file .env.vm -f compose.vm.yml down
```

Dữ liệu MySQL được giữ trong Docker volume. Tùy chọn `down -v` sẽ xóa volume, nên dùng lệnh `down` ở trên khi mục tiêu chỉ là dừng hệ thống.

### Đổi mật khẩu quản trị

```bash
sudo docker compose --env-file .env.vm -f compose.vm.yml exec watcher python manage.py changepassword admin
```

## 25. Tài liệu và nguồn tham khảo

| Tài liệu/nguồn | Đường dẫn |
|---|---|
| Mã nguồn dự án | https://github.com/thalesgroup-cert/Watcher |
| Tài liệu Watcher | https://thalesgroup-cert.github.io/Watcher/ |
| Hướng dẫn vận hành riêng của máy ảo | File `RUN-VM.md` trong thư mục dự án |
| Danh sách ví dụ đã thêm | File `monitoring-examples.json` |
| Kết quả kiểm tra ví dụ đã xuất | File `monitoring-examples-results.json` |
| Tài liệu GPT-5 | https://developers.openai.com/api/docs/models/gpt-5 |
| CVE mẫu ImageMagick/Ruby | https://access.redhat.com/security/cve/CVE-2023-5349 |
| Nguồn RSS CERT-FR | https://cert.cyber.gouv.fr/flux-rss/ |
| Dự án OWASP Juice Shop | https://owasp.org/projects/juice-shop |

Để bắt đầu dùng Watcher cho nhu cầu của chính mình, hãy chọn **một tên miền đang quản lý** và **một sản phẩm đang sử dụng**, cấu hình theo các mục tương ứng rồi đọc kết quả trước khi mở rộng danh sách theo dõi.
