# Cài đặt GoShiSen-Enforce

GoShiSen-Enforce là tường lửa fail-closed, có trạng thái dựa trên
nftables/NFQUEUE. Hướng dẫn này bao gồm việc cài đặt từ nhị phân
phát hành chính thức. Daemon chỉ quản lý bảng nftables của riêng
nó (`inet goshisen`); nó không bao giờ động vào quy tắc tường lửa khác.

## Nền tảng được hỗ trợ

Các tổ hợp sau được build và xác thực trong CI:

| Kiến trúc | Build | Xác thực runtime | Ghi chú |
|---|---|---|---|
| `linux/amd64` | PASS | PASS (CI + cục bộ) | Mục tiêu chính |
| `linux/arm64` | PASS | PASS (CI) | Build liên kết tĩnh; xác thực runtime trên arm64 bị giới hạn bởi mức độ sẵn có của runner arm64 — xem Ghi chú tương thích |

- Cần Go 1.26+ để build từ nguồn: `go.mod` khai báo `go 1.26.0` và ghim
  `toolchain go1.27.5` (nhị phân phát hành đã build sẵn và không cần
  toolchain).
- Daemon là nhị phân tĩnh: không cần thư viện chia sẻ.
- Nhị phân `nft` phải có mặt khi chạy.

### Yêu cầu kernel

Daemon xác minh các điều này lúc khởi động và từ chối chạy (báo
lỗi lớn) nếu thiếu:

- Hỗ trợ NFQUEUE (`CONFIG_NETFILTER_NETLINK_QUEUE`, hoặc module
  `nfnetlink_queue`).
- nftables (`CONFIG_NF_TABLES`).
- conntrack (`CONFIG_NF_CONNTRACK`; các module `nf_conntrack`,
  `nf_conntrack_netlink`).
- Network namespace chỉ cần cho lab tích hợp, không cần cho bản thân
  daemon.
- `/proc/net/netfilter/nfnetlink_queue` (telemetry tràn hàng đợi).

### Tiện ích bắt buộc

- `nft` (nftables userspace) — daemon chạy nó để cài/liệt kê/
  dọn bảng của mình.
- Để xác thực `--interface`, danh sách giao diện mạng của hệ điều hành
  (không cần gói bổ sung).

## Xác minh bộ tệp phát hành đã tải đầy đủ

`scripts/verify-release-assets.sh` kiểm tra cả hai kho lưu trữ CLI,
`checksums.txt` và `sbom.spdx.json`, gồm chữ ký và nguồn gốc của chúng.
Script từ chối khi thiếu tệp bắt buộc hoặc có nhiều APK thay vì chọn tùy ý.
Thư mục chỉ có CLI được hỗ trợ khi không truyền `--apk-sha256`; nếu truyền
tùy chọn này thì phải có đúng một APK khớp với digest đã ghi nhận.

Xác minh APK yêu cầu cả mã thoát thành công của `apk verify` lẫn kết quả
đáng tin cậy. Mỗi `--sha256 file=hash` truyền cho `scripts/apk-verify.sh`
phải trỏ đến một APK được chọn; đường dẫn viết sai là lỗi, không phải một
gói được bỏ qua kiểm tra. Các kiểm tra này không thay thế việc xác minh
độc lập khóa công khai đáng tin cậy.

## Cài đặt từ nhị phân phát hành

1. Tải kho lưu trữ cho kiến trúc của bạn và tệp checksums. Đặt `TAG` là bản
   phát hành bạn đang cài (`v0.3.1` là bản hiện tại):

   ```bash
   cd /tmp
   TAG=v0.3.1
   curl -LO "https://github.com/88kbleirad/GoShiSen-Enforce/releases/download/$TAG/goshisen-linux-amd64.tar.gz"
   curl -LO "https://github.com/88kbleirad/GoShiSen-Enforce/releases/download/$TAG/checksums.txt"
   ```

2. Xác minh checksum SHA-256:

   ```bash
   grep goshisen-linux-amd64.tar.gz checksums.txt | sha256sum -c -
   ```

3. Xác minh chữ ký Ed25519 với khóa công khai phát hành:

   ```bash
   curl -LO "https://github.com/88kbleirad/GoShiSen-Enforce/releases/download/$TAG/public_key.pem"
   curl -LO "https://github.com/88kbleirad/GoShiSen-Enforce/releases/download/$TAG/goshisen-linux-amd64.tar.gz.sig"
   openssl pkeyutl -verify -rawin -pubin -inkey public_key.pem \
     -in goshisen-linux-amd64.tar.gz -sigfile goshisen-linux-amd64.tar.gz.sig
   ```

   Lệnh phải in `Signature Verified Successfully`, nhưng điều đó chỉ nói *một*
   khóa nào đó đã ký tệp: `public_key.pem` đi kèm bản phát hành, nên phải kiểm
   tra **danh tính** của khóa. Tải khóa từ đúng bản phát hành bạn đang cài,
   **không** lấy từ `main` (anchor có thể được xoay), rồi so vân tay với cả hai
   nơi mà pipeline công bố — mục `## Verification key` trong release notes (các
   bản sau v0.2.9) và anchor được commit tại đúng tag bạn cài:

   ```bash
   # a) vân tay của khóa bạn vừa tải
   openssl pkey -pubin -in public_key.pem -outform DER | sha256sum
   # b) anchor được commit tại tag đó (lịch sử git, không phải asset phát hành)
   git show "$TAG":keys/goshisen-release.pub.pem | openssl pkey -pubin -outform DER | sha256sum
   ```

   Điều phép kiểm này chứng minh, và điều nó không chứng minh: khối trong release
   notes được sinh từ chính `keys/goshisen-release.pub.pem` mà pipeline phát hành
   dưới tên `public_key.pem`, còn (b) đọc đúng tệp đó từ lịch sử của tag — nên
   hai giá trị khớp nhau **theo cách dựng**, không phải nhờ hai nguồn độc lập.
   Phép kiểm bắt được bản tải bị thay, khóa cũ, hoặc archive phát hành dưới sai
   khóa; nhưng nó **không** phải một trust root độc lập: kẻ ghi được vào
   repository trước khi phát hành có thể đổi cả khóa, release notes và tag cùng
   lúc. Ký tag (đã dự kiến, chưa bật) mới là thứ tạo ra trust root độc lập đó.

   Cả hai phải bằng
   `e9b4bf1194ce90d2377720102748460404eacbc7aba9aa8ad48532cd63294fb9`
   (key ID `bdda690b97a4f49e`; SHA-256 của DER SubjectPublicKeyInfo) cho các bản
   phát hành sau v0.2.9, và
   `24215e016621925215dec0ad6ea14ac74253a4e97249a973e89d649a2217cca0`
   (key ID `f955ede984245d64`, khóa tạo 2026-11-13) cho v0.2.1–v0.2.9 — tại các
   tag đó, anchor được commit *chính là* khóa ấy, và `main` giữ nó dưới tên
   `keys/goshisen-release-2026-11-13.pub.pem`; v0.2.9 trở về trước chưa có mục
   notes, nên dùng (b) ở đó. Xem
   [`docs/release/release-key-rotation-2026-11-28.md`](../../../../docs/release/release-key-rotation-2026-11-28.md).

   Anchor đó **chỉ** là khóa phát hành CLI. Gói OpenWrt được ký bằng khóa khác —
   anchor APK `keys/goshisen-apk.pub.pem` (EC P-256,
   `542bb7ae9058fee9b4d37ed30b0af44f234ea7cb8866daa1ffc71a7bc37c839d`), chưa từng
   xoay và là khóa **duy nhất** thuộc `/etc/apk/keys/` — xem
   [`openwrt.md`](openwrt.md) §Signing. Không bao giờ đặt anchor phát hành CLI ở đó.

4. Giải nén và cài đặt:

   ```bash
   tar xzf goshisen-linux-amd64.tar.gz
   sudo install -m 0755 goshisen-linux-amd64/goshisen /usr/local/bin/goshisen
   sudo install -d -m 0755 /etc/goshisen /var/lib/goshisen
   sudo install -m 0644 goshisen-linux-amd64/INSTALL.md /usr/share/doc/goshisen/
   ```

5. Xác minh nhị phân đã cài:

   ```bash
   goshisen --version     # phải in phiên bản trong $TAG, không có "v": vd. goshisen 0.3.1
   goshisen --help
   ```

## Cấu hình

Một tệp chính sách tối thiểu:

```yaml
version: 1
default_action: DROP
rules:
  - id: allow-ssh
    action: ACCEPT
    protocol: tcp
    dst_port: 22
    state: [NEW]
  - id: allow-estab
    action: ACCEPT
    state: [ESTABLISHED, RELATED]
```

Chạy:

```bash
sudo goshisen --config /etc/goshisen/goshisen.yaml
```

Xem `docs/user-guide.md` để biết tham chiếu cấu hình đầy đủ.

## Capability Linux bắt buộc

Daemon cần:

- `CAP_NET_ADMIN` — quản lý quy tắc nftables và bind NFQUEUE.
- `CAP_NET_RAW` — raw packet socket (NFQUEUE).

Chạy với root hoặc cấp chính xác các capability này:

```bash
sudo setcap cap_net_admin,cap_net_raw+ep /usr/local/bin/goshisen
```

Chạy với người dùng không đặc quyền sau khi nhị phân được cấp các
capability trên. Không chạy với capability rộng hơn.

## Khởi động dịch vụ (systemd)

Một tệp đơn vị được tăng cường bảo mật có sẵn tại `deployments/systemd/goshisen.service`.
Cài nó, tạo tệp chính sách, và khởi động:

```bash
sudo cp deployments/systemd/goshisen.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now goshisen
```

Dịch vụ dùng `Restart=always` — sau crash daemon khởi động lại
và cài lại hook của nó (fail-closed theo thiết kế).

### Tăng cường bảo mật (F-02)

Tệp đơn vị đi kèm được sandbox bằng đúng những directive mà hành vi của
daemon biện minh được; xem mức phơi nhiễm hiện tại bằng
`systemd-analyze security goshisen.service`.

- **Đã đặt**: `NoNewPrivileges=yes`; `CapabilityBoundingSet=CAP_NET_ADMIN
  CAP_NET_RAW` (`NET_ADMIN` cho nftables/NFQUEUE, `NET_RAW` cho socket
  netlink thô); `RestrictAddressFamilies=AF_NETLINK AF_INET AF_INET6
  AF_UNIX`; `ProtectSystem=strict`; `ProtectHome=yes`; `PrivateTmp=yes`;
  `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`,
  `ProtectKernelLogs=yes`; `ProtectControlGroups=yes`;
  `ProtectClock=yes`; `ProtectHostname=yes`;
  `RestrictNamespaces=mnt net`; `RestrictSUIDSGID=yes`;
  `RestrictRealtime=yes`; `LockPersonality=yes`; `UMask=0077`.
- **Vào network namespace**: đơn vị đặt `NetworkNamespacePath=/run/netns/gsh_fw`
  và chạy daemon trực tiếp, nên systemd vào namespace trước khi exec và
  dịch vụ **không** cần `CAP_SYS_ADMIN` (đã kiểm chứng runtime 2026-12-03:
  với tiền tố `ip netns exec` và bỏ capability đó, khởi động thất bại với
  `setting the network namespace "gsh_fw" failed: Operation not permitted`;
  với `NetworkNamespacePath=` và cùng bounding set rút gọn, daemon bind
  NFQUEUE và thực thi, `CapEff` `0x3000`). Namespace phải tồn tại **trước**
  khi dịch vụ khởi động (`scripts/lab.sh up`, hoặc `ip netns add gsh_fw`);
  nếu thiếu, unit thất bại thay vì âm thầm chạy ở namespace host. Có thể
  thêm guard `ExecStartPre=`/`Requires=` để báo lỗi sớm hơn nhưng **không**
  đặt — chưa được kiểm chứng runtime.
- **Đường dẫn store**: `ProtectSystem=strict` cần store ghi được, nên đơn
  vị dùng `StateDirectory=goshisen` và `--policy-dir /var/lib/goshisen` —
  trước đây giá trị mặc định tương đối `policy_store` được giải thành
  `/policy_store` theo thư mục làm việc của dịch vụ. Chuyển store cũ bằng
  chuỗi lệnh có kiểm tra (từng lệnh riêng; `mv` không được nuốt lỗi):

  ```bash
  sudo ls -l /policy_store/                   # nguồn phải tồn tại và đọc được
  sudo mv /policy_store/* /var/lib/goshisen/  # không 2>/dev/null: lỗi phải hiện ra
  sudo ls -l /var/lib/goshisen/               # kỳ vọng file 0600 và active.json
  ```

  Nâng cấp **không** migrate là im lặng: store mới rỗng, `/policy_store` cũ
  bị bỏ qua không cảnh báo, policy đang dùng vẫn lấy từ `--policy-file`, và
  lịch sử version/rollback không còn (đã kiểm chứng runtime 2026-12-03,
  T5b/T5c).
- **Drop-in capability (đã kiểm chứng runtime 2026-12-03)**: danh sách
  capability của systemd **cộng dồn** giữa các drop-in — muốn *bỏ* một
  capability phải reset danh sách trước (`CapabilityBoundingSet=` trên dòng
  riêng) rồi mới đặt tập mong muốn, nếu không giá trị gốc vẫn giữ.
- **Tìm `nft` (đã kiểm chứng runtime 2026-12-03)**: daemon exec `nft` theo
  `PATH` và tìm thấy nó qua `PATH` mặc định của dịch vụ systemd (trên Debian
  `/usr/sbin/nft`), rộng hơn `PATH` đăng nhập của người vận hành — không cần
  đường dẫn tuyệt đối trong unit.
- **Cố ý KHÔNG đặt**: `SystemCallFilter=`, `MemoryDenyWriteExecute=`,
  `PrivateDevices=` (hook đưa ruleset vào `nft -f /dev/stdin`),
  `ProcSubset=pid` (daemon đọc `/proc/net/netfilter/nfnetlink_queue`) và
  các hạn chế namespace ngoài `mnt net`. Mỗi cái cần test runtime trong
  network namespace thật trước khi bật an toàn.
- **Xác minh**: `systemd-analyze verify deployments/systemd/goshisen.service`
  và `systemd-analyze security goshisen.service`, sau đó
  `sudo systemctl start goshisen` và `nft list table inet goshisen`.

Tăng cường bảo mật không đổi mô hình fail-closed: khi crash, systemd khởi
động lại daemon trong khi kernel tiếp tục DROP cho tới khi hook được cài
lại và queue được bind lại.

## Kích hoạt tường lửa an toàn

Chính sách DROP chỉ áp dụng cho gói đi qua queue. Nếu chưa có hook,
việc daemon từ chối khởi động không chặn chuyển tiếp. Để kích hoạt an toàn:

1. Bắt đầu với chính sách cho phép trước (vd: ACCEPT tất cả) và xác
   minh API truy cập được, sau đó áp dụng chính sách hạn chế qua API
   (`PUT /v1/policy`) hoặc tải lại.
2. Khi có lỗi bất kỳ, chính sách trước vẫn hoạt động; daemon không bao
   giờ âm thầm fail open.

## Nâng cấp

**Thay đổi không tương thích từ R7.** Bảng `inet goshisen` rỗng, không có
nhãn (kể cả bản v0.3.1), lẫn nhãn hoặc không đọc được sẽ không được thay
tự động. Đừng thử ép bằng cách khởi động lại. Chỉ một bên được quản lý bảng.

1. Cô lập lưu lượng hoặc dùng lớp bảo vệ chuyển tiếp độc lập. Dừng trình giám sát,
   daemon và mọi công cụ ghi vào bảng trong đúng network namespace.
2. Sao lưu `nft -a list table inet goshisen`. Đối chiếu chủ sở hữu, handle và
   toàn bộ nội dung với phiên bản và cấu hình cũ. Nếu chưa rõ, giữ nguyên bảng.
3. Chỉ khi người vận hành đã xác nhận và phê duyệt riêng lần chuyển đổi này,
   kiểm tra lại ngay rồi tự gỡ bảng cũ bằng `nft delete table inet handle H`
   với H vừa xác minh. Mọi thay đổi đều huỷ phê duyệt. Không dùng cleanup cũ.
4. Khởi động bản mới khi bảng không còn. Kiểm tra cả luồng cho phép và từ chối
   trên IPv4 và IPv6 trước khi bỏ bảo vệ. Nếu lỗi, giữ bảo vệ và phục hồi bản
   sao đã kiểm tra. Khi hạ cấp, rà soát trước các script cũ có thể xoá theo tên.

Với bảng đã có nhãn hợp lệ:

1. Tải và xác minh nhị phân phát hành mới như trên.
2. Dừng dịch vụ: `sudo systemctl stop goshisen`.
3. Thay nhị phân: `sudo install -m 0755 ... /usr/local/bin/goshisen`.
4. Khởi động và xác minh: `sudo systemctl start goshisen`; kiểm tra
   `goshisen --version` và API health.

Kho chính sách bền vững (`/var/lib/goshisen`) sống sót qua nâng cấp;
chính sách đang hoạt động được áp dụng lại khi khởi động lại.

## Hồi lùi

1. Giữ kho lưu trữ phát hành trước (đã xác minh checksum).
2. Dừng, cài nhị phân trước, khởi động — giống nâng cấp.
3. Xác minh đầu ra phiên bản khớp với bản phát hành đã hồi lùi.

## Xử lý sự cố

- **`hook: nft binary not found`** — cài `nftables` (`apt install
  nftables` / `dnf install nftables`).
- **`cannot bind queue: operation not permitted`** — tiến trình thiếu
  `CAP_NET_ADMIN`; cấp capability hoặc chạy với root.
- **`config: interface ... not found`** — tên giao diện đã cấu hình
  sai hoặc không up; dùng `--interface` với giao diện thật.
- **Cảnh báo tràn hàng đợi** — daemon ghi cảnh báo giới hạn tần suất
  khi kernel DROP gói; xem `docs/user-guide.md` để biết cài đặt.
- **Tường lửa có vẻ chặn mọi thứ** — xác minh daemon đang chạy
  (`systemctl status goshisen`), hook đã cài
  (`nft list table inet goshisen`), và hành động mặc định của chính sách
  là ACCEPT nếu đó là ý định.

## Gỡ bỏ an toàn

```bash
sudo systemctl stop goshisen
sudo goshisen hook cleanup || exit 1
sudo rm /usr/local/bin/goshisen
sudo rm -rf /etc/goshisen /var/lib/goshisen
sudo systemctl disable goshisen 2>/dev/null || true
sudo rm /etc/systemd/system/goshisen.service
sudo systemctl daemon-reload
```

Cleanup chỉ gỡ bảng đã xác minh sau khi daemon dừng. Nếu có xung đột, giữ
nguyên bảng và liên hệ chủ sở hữu trước khi tiếp tục.

## Tái tạo apk phát hành

Một thẻ phát hành không thể chứa hash của chính nó, nên `openwrt/Makefile`
**tại thẻ** vẫn ghim commit nguồn của bản phát hành *trước*; chỉ commit ghim
hậu-thẻ (post-tag pin commit) mới chuyển `PKG_SOURCE_VERSION` sang commit của
thẻ. Vì vậy build tại commit của thẻ sẽ âm thầm nhúng daemon của bản trước —
build phải chạy tại commit ghim:

```bash
# v0.3.1: commit của thẻ là 13f930c2c035ef07528d22b753b52a52cf4c8302;
# commit ghim hậu-thẻ là b17ce4b97226c957094f4bbf3473dfb731da96d0.
scripts/check-apk-build-pin.sh --tag v0.3.1 \
  --commit b17ce4b97226c957094f4bbf3473dfb731da96d0
scripts/build-apk-release.sh --tag v0.3.1 \
  --commit b17ce4b97226c957094f4bbf3473dfb731da96d0 ...
```

`check-apk-build-pin.sh` từ chối commit mà `openwrt/Makefile` không ghim
`PKG_SOURCE_VERSION` vào commit của thẻ, và `build-apk-release.sh --tag` chạy
gate đó trước khi build. Ghi chú của mỗi bản phát hành nêu commit ghim của nó
(vd. `docs/release/v0.3.1-notes.md`); đó là commit mà `openwrt/Makefile` mang
`PKG_VERSION` bằng phiên bản thẻ và `PKG_SOURCE_VERSION` bằng chính commit của thẻ.

## Xác minh thẻ phát hành

Ký thẻ phát hành (SSH `allowed_signers` / GPG) là một **mục tiêu**, chưa
phải yêu cầu đang hiệu lực: nó chỉ trở thành yêu cầu khi người bảo trì
cấu hình khóa ký và commit trust anchor (xem
`docs/release/signed-tags-plan.md`). Cho tới lúc đó, thẻ phát hành là thẻ
annotated nhưng **chưa ký**. Hãy xác minh những gì có thể trước khi
build từ một thẻ:

```bash
git fetch --tags origin
git tag -v vX.Y.Z        # có ý nghĩa khi đã cấu hình ký thẻ
```

Khi đã cấu hình ký, thẻ đã ký in ra `Good "git" signature for
<principal> ...`; thẻ chưa ký in ra `error: no signature found` — đừng
build bản phát hành từ thẻ đó. Gate phía phát hành trong
`scripts/release-pin-gate.sh` chỉ thực thi kiểm tra chữ ký khi được bật
tường minh (`GATE_TAG_SIGN_CHECK=1`); đây không phải yêu cầu đang hiệu
lực cho tới khi người bảo trì cấu hình khóa ký. Quy trình và quản lý
khóa: `docs/release/signed-tags-plan.md`.

## Ghi chú tương thích

- **IPv6 (queue 101):** TCP/UDP IPv6 được forward được xếp hàng trên queue
  `101` (bảng `inet`) và fail closed dưới chính sách DROP — peer portid
  khác 0 trong `/proc/net/netfilter/nfnetlink_queue` nghĩa là socket
  AF_INET6 đã bind. IPv6 ACCEPT có trạng thái yêu cầu **mẫu quy tắc hai
  chiều chuẩn**: cho phép `NEW` cho từng dịch vụ theo một hướng cộng một
  quy tắc ACCEPT `state: [ESTABLISHED, RELATED]` không có src/dst (đã
  xác minh đầu-cuối trên kernel 6.12.112; issue #5). Quy tắc established
  theo hướng cụ thể sẽ DROP ACK/data hướng gốc của client và bắt tay bị
  kẹt — đó là ngữ nghĩa chính sách, không phải lỗ hổng IPv6. Quy tắc
  IPv6 không trạng thái (src/dst/proto/port, không `state`) được hỗ trợ
  và xác minh; xem `docs/openwrt.md` để biết bố trí bảng `inet` phía
  daemon.
- Nhị phân build với `CGO_ENABLED=0`; không phụ thuộc libc cho bản thân
  daemon.
- Nhị phân `nft` userspace phải khớp tập tính năng nftables của kernel
  đích; daemon xác minh quy tắc queue cài được.
- Xác thực runtime arm64 hiện chạy trong CI nơi có sẵn runner arm64; nếu
  bạn dùng arm64 trong production mà không có xác thực CI, hãy chạy
  `sudo make integration` trên máy arm64 trước.
- Không có nền tảng nào khác hiện được build hoặc quảng cáo.
