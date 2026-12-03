# Năm máy cùng quét, dữ liệu tập trung ở máy chủ

## Mô hình

- Máy chủ của `tranvangiabao96206`: Tailscale `100.125.161.12`, chạy web/API, MySQL, SearxNG, CertStream và **worker giống các máy khác**.
- Bốn máy còn lại kéo **cùng mã nguồn**, chạy worker + SearxNG và nhận việc qua Tailscale.
- Mọi worker có cùng khả năng: tìm nguồn RSS qua tìm kiếm, khám phá RSS trên trang web, đọc bài/tìm từ khóa, dnstwist, thu thập OpenPhish/Phishing Army, lấy dữ liệu CVE/ransomware.
- Không chia máy cố định theo vai trò. Worker lấy các loại việc luân phiên; tên miền/trang/nguồn khác nhau được phân công cho các máy khác nhau.
- Kết quả được gửi về API trung tâm để kiểm tra và lưu vào **MySQL trên máy chủ**. Worker không được cấp mật khẩu MySQL; mỗi máy có SQLite cho danh sách việc và kết quả chờ gửi, không chạy bản sao web/MySQL.
- RSS, khám phá nguồn và dnstwist không có khoảng nghỉ cố định sau thành công. Các tác vụ CVE/ransomware giữ giới hạn cập nhật gốc để không truy vấn quá mức. AI, quản trị, thông báo và luồng CertStream vẫn được điều phối tại máy chủ.

## Cách nhận diện máy

Mỗi máy có một **secret ngẫu nhiên riêng**, ánh xạ ở máy chủ tới tên máy, tài khoản và IP Tailscale. Cơ sở dữ liệu chỉ giữ hash của secret; API trạng thái không trả secret/hash. Không dùng chung secret cho hai máy.

`hn090520112` không được cấp cấu hình worker và bị từ chối nếu được đánh dấu bằng tài khoản này; không xóa tài khoản hay thiết bị khỏi Tailscale.

## Chuẩn bị tại máy chủ

Chạy từ thư mục `Watcher` của checkout:

```bash
docker compose --env-file .env.vm -f compose.vm.yml exec watcher python manage.py migrate --noinput
python3 scripts/init_cluster.py
```

`init_cluster.py` đọc đúng danh sách Tailscale hiện có, kiểm tra máy chủ và số máy, tạo/cấp lại secret riêng cho từng máy. Chỉ chạy lại khi chủ động muốn **đổi secret của cả nhóm**; secret cũ sẽ mất hiệu lực.

Các tệp riêng nằm trong `.worker-secrets/<tên-máy>.env`, quyền `600`, thư mục quyền `700`. Tệp của máy chủ được sao chép thành `.env.worker-central`. Các đường dẫn này đã được bỏ qua bởi Git.

Danh sách máy đã chuẩn bị trong môi trường này:

| Máy | Tài khoản Tailscale | Tệp cấu hình riêng |
| --- | --- | --- |
| db1 (máy chủ) | tranvangiabao96206 | `.worker-secrets/db1.env` |
| thaibao-server | chite0157 | `.worker-secrets/thaibao-server.env` |
| chung-virtual-machine | vovanchung357 | `.worker-secrets/chung-virtual-machine.env` |
| ubuntu-server | baodn123123124 | `.worker-secrets/ubuntu-server.env` |
| binh-virtual-machine | binhcs2006 | `.worker-secrets/binh-virtual-machine.env` |

Mã nguồn cluster phải được đẩy lên GitHub trước khi các máy khác chạy lệnh clone/pull bên dưới. Chỉ đưa mã nguồn và tệp mẫu `.env.worker.example` lên Git; giữ các tệp cấu hình thật tại máy chủ.

Bật máy chủ kèm worker cục bộ:

```bash
docker compose --env-file .env.vm -f compose.vm.yml -f compose.cluster.yml up -d --no-deps --force-recreate watcher worker_local
```

Máy chủ cần online, Tailscale chạy và TCP 9002 truy cập được qua Tailscale. Không cần mở MySQL hoặc cổng mới ra Internet.

## Mỗi máy còn lại

Chủ máy gửi **riêng tệp đúng tên máy** cho từng người qua kênh riêng. Không gửi chung cả thư mục secrets và không dán secret lên issue, README hay nhóm công khai.

### 1. Kiểm tra trước khi cài

Trên máy worker Linux, chạy:

```bash
git --version
docker --version
docker compose version
tailscale status
tailscale ping 100.125.161.12
curl --connect-timeout 10 -o /dev/null -w '%{http_code}\n' http://100.125.161.12:9002/api/cluster/claim/
```

Lệnh HTTP cuối trả `401` là đúng: đã tới được máy chủ, nhưng chưa gửi secret. Nếu timeout, kiểm tra máy chủ có bật, kết nối Tailscale và quyền truy cập TCP 9002 trong tailnet.

Nếu Ubuntu chưa có Docker/Compose, cài theo [hướng dẫn chính thức của Docker](https://docs.docker.com/engine/install/ubuntu/), gồm gói `docker-compose-plugin`. Nếu lệnh Docker báo `permission denied`, chạy các lệnh Docker bên dưới với `sudo`.

### 2. Kéo mã nguồn

Trên máy worker:

```bash
git clone https://github.com/Giabao96206/Linux_Final_V2.git
cd Linux_Final_V2/Watcher
# Nếu đã clone: git pull
```

### 3. Nhận file riêng của đúng máy

Ví dụ máy `thaibao-server`: chủ máy gửi riêng file `.worker-secrets/thaibao-server.env`. Lưu file nhận được ở `~/Downloads/thaibao-server.env`, rồi chạy trong thư mục `Linux_Final_V2/Watcher`:

```bash
install -m 600 ~/Downloads/thaibao-server.env .env.worker
```

Ba máy khác thay tên file tương ứng trong bảng phía trên. Không dùng file `db1.env` cho máy bạn, vì file của máy chủ dùng địa chỉ Docker nội bộ.

Cấu trúc file `.env.worker`:

```dotenv
WATCHER_SERVER_URL=http://100.125.161.12:9002
WATCHER_WORKER_SECRET=secret_64_ky_tu_duoc_cap_rieng
WATCHER_CONCURRENCY=2
```

### 4. Khởi chạy

```bash
chmod 600 .env.worker
docker compose -f compose.worker.yml pull
docker compose -f compose.worker.yml up -d
docker compose -f compose.worker.yml ps
docker compose -f compose.worker.yml logs -f --tail=30 worker
```

Không chạy `compose.vm.yml` trên các máy worker. `compose.worker.yml` đã mang đủ chương trình worker và SearxNG, sử dụng các thư viện/dnstwist sẵn trong image Watcher. Mỗi máy tối đa hai tác vụ đồng thời; máy yếu có thể đổi `WATCHER_CONCURRENCY=1` rồi tạo lại container.

Log `Running ...` là đang quét; `Saved ...` nghĩa là máy chủ đã nhận và lưu kết quả. `Ctrl+C` chỉ thoát xem log; container tiếp tục chạy nền và tự chạy lại khi Docker khởi động.

### 5. Cập nhật hoặc dừng worker

Trong thư mục `Linux_Final_V2/Watcher`:

```bash
git pull --ff-only
docker compose -f compose.worker.yml up -d --force-recreate worker
```

File `.env.worker` được giữ riêng khi cập nhật mã nguồn. Để tạm dừng, chạy `docker compose -f compose.worker.yml stop`; để bật lại, chạy `docker compose -f compose.worker.yml up -d`.

Nếu log báo `401`, kiểm tra secret được cấp cho đúng máy; nếu `403`, máy đã bị thu hồi hoặc thuộc tài khoản bị loại. Lỗi một nguồn RSS không đồng nghĩa toàn bộ worker dừng; xem các dòng `Saved ...` và số tác vụ hoàn tất trên web.

## Kiểm tra

Vào **Theo dõi an ninh mạng** hoặc **Theo dõi tên miền đáng ngờ**, xem bảng **Các máy cùng tham gia quét**:

- Đủ năm tên máy, nhưng chỉ máy đã khởi chạy worker mới hiện **Đang kết nối**.
- Máy chủ có nhãn **Máy chủ + worker**.
- Tên công việc và số tác vụ hoàn tất tăng dần; các worker không bị gán cố định một loại công việc.
- Worker gửi heartbeat mỗi 20 giây. Mất heartbeat thì giao diện chuyển trạng thái sau khoảng 90 giây; công việc được máy khác nhận lại khi lease 180 giây hết hạn.
- Kết quả trả về phải khớp worker, mã lease hiện tại và hạn lease. Kết quả cũ hoặc gửi lại bị từ chối, tránh ghi trùng do kết nối chập chờn.
- Lỗi nguồn có thời gian thử lại ngắn; không quay vòng lỗi vô hạn gây quá tải.

## Thu hồi một máy

Trên máy chủ:

```bash
docker compose --env-file .env.vm -f compose.vm.yml exec watcher python manage.py cluster_worker_key --name TEN_MAY --revoke
```

Cấp secret mới cho một máy:

```bash
# Lưu đầu ra vào tệp riêng, không đưa vào Git hoặc chụp màn hình có secret.
umask 077
docker compose --env-file .env.vm -f compose.vm.yml exec -T watcher python manage.py cluster_worker_key --name TEN_MAY --owner TAI_KHOAN --ip IP_TAILSCALE > .worker-secrets/TEN_MAY.secret
```

Cập nhật giá trị trong `.env.worker` của đúng máy rồi chạy lại `docker compose -f compose.worker.yml up -d --force-recreate worker`.

## Giới hạn

Hàng đợi tránh phát cùng một lease cho nhiều máy, nhưng tác vụ có thể phải thực hiện lại sau lỗi hoặc mất kết nối. Việc lưu dữ liệu được kiểm tra chống trùng và từ chối lease cũ; đây không phải cam kết mọi yêu cầu mạng chỉ được thực hiện đúng một lần. Nguồn công khai có giới hạn cập nhật riêng, và một báo cáo phishing vẫn cần xác minh.

## Tiếp tục quét khi máy chủ tắt — hàng đợi cục bộ

Mỗi worker giữ một SQLite trên Docker volume `worker_state`, gồm danh sách việc đã tải, các nguồn mới tự tìm được và kết quả chờ gửi. Worker cần kết nối máy chủ thành công ít nhất một lần để nhận cấu hình tên miền/nguồn; secret riêng không chứa danh sách tên miền. Khi chưa từng nhận việc và máy chủ đang tắt, máy mới chưa có cấu hình để quét.

Sau lần kết nối đầu:

1. Khi máy chủ mất kết nối, worker tiếp tục chạy các việc đã lưu: tìm RSS, khám phá trang mới, đọc RSS, dnstwist và tải feed công khai. Các trang/feed RSS mới được đưa ngay vào hàng đợi cục bộ, không chờ máy chủ.
2. Kết quả được nén và ghi xuống đĩa trước khi gửi. Khởi động lại worker hoặc tạo lại container vẫn giữ hàng đợi trong volume.
3. Khi máy chủ trở lại, worker tự tải cấu hình mới và gửi lần lượt kết quả chờ. Máy chủ xác thực secret, kiểm tra nguồn/đích và dùng mã sự kiện riêng để chống ghi trùng khi phải gửi lại.
4. Chỉ sau khi máy chủ xác nhận đã lưu, worker mới xóa kết quả tương ứng khỏi hàng đợi gửi. RSS/tên miền được hợp nhất với dữ liệu hiện có. Snapshot phishing cũ chỉ bổ sung lịch sử, không ghi đè trạng thái hiện hành hoặc ghi chú phân loại. Snapshot CVE/ransomware cũ vẫn bổ sung bản ghi chưa có; bản ghi đã tồn tại giữ nguyên thông tin mới hơn.

Đây là đồng bộ về máy chủ rồi phân phối danh sách việc mới cho các worker. Các máy không trao đổi bản sao MySQL trực tiếp với nhau và chưa có web dashboard riêng khi máy chủ tắt. Web, AI và việc gửi thông báo vẫn phụ thuộc máy chủ; worker không cung cấp các dịch vụ này khi máy chủ tắt. Khi mất điều phối, nhiều máy có thể quét cùng một nguồn; kết quả vẫn được kiểm tra chống trùng lúc nhập.

### Cập nhật máy chủ và worker đã cài

Máy chủ (quyền Docker có thể cần `sudo`):

```bash
# Sau khi đã cập nhật mã nguồn
docker compose --env-file .env.vm -f compose.vm.yml exec watcher python manage.py migrate --noinput
docker compose --env-file .env.vm -f compose.vm.yml -f compose.cluster.yml up -d --no-deps --force-recreate watcher worker_local
```

Bốn máy worker, trong `Linux_Final_V2/Watcher`:

```bash
git pull --ff-only
docker compose -f compose.worker.yml up -d --force-recreate worker
docker compose -f compose.worker.yml logs -f --tail=40 worker
```

Giữ nguyên `.env.worker` và secret đang dùng. Không cần tạo lại secret. Log `offline cache` cho biết đang quét bằng danh sách cục bộ; `Queued locally` là đã lưu kết quả trên máy; `Synced observation` nghĩa là máy chủ đã xác nhận nhập.

### Xem dung lượng và số kết quả chờ trên từng máy

```bash
docker compose -f compose.worker.yml exec worker python /app/worker_store.py
```

Trên máy chủ, dùng cùng lệnh `exec worker_local` với hai file Compose của máy chủ. Trên web, cột **Hàng đợi cục bộ (báo gần nhất)** hiển thị số kết quả worker đã báo lần gần nhất; khi máy chủ tắt không thể xem số liệu mới qua web.

Dung lượng kết quả chờ mặc định tối đa khoảng 1 GB dữ liệu nén mỗi máy (có thể vượt nhẹ bởi việc đang chạy). Có thể thêm `WATCHER_OUTBOX_MAX_MB=2048` trong `.env.worker`, rồi tạo lại container worker để tăng lên 2 GB. Khi đầy, worker tạm ngừng nhận/quét việc mới và vẫn cố gửi hàng đợi; không tự xóa kết quả chưa đồng bộ. Dữ liệu bị máy chủ từ chối được giữ lại để kiểm tra và không chặn các kết quả hợp lệ tiếp theo.

Volume giữ hàng đợi cần được giữ nguyên khi cập nhật. Lệnh `docker compose down -v` sẽ xóa volume và các kết quả chưa gửi; dùng `stop` hoặc `up -d --force-recreate worker` cho vận hành thông thường.

## Săn tên miền độc lập và nguồn phishing mở rộng

Xem [hướng dẫn nguồn và cách tự tìm tên miền](HUONG_DAN_TIM_TEN_MIEN_GIA_MAO.md). Worker mới hỗ trợ thêm tác vụ `phishing_hunt`; API tự nhận biết khả năng của phiên bản worker để giữ tương thích với máy chưa cập nhật.
