# Khung đánh giá hệ thống kiểm thử bảo mật Web/API

> **Mục đích:** Tổng hợp các metric, công thức và phương pháp đánh giá chất lượng, độ bao phủ, hiệu năng, chi phí và mức độ can thiệp của con người/LLM trong hệ thống kiểm thử bảo mật Web/API.
>
> **Phạm vi:** Tài liệu này mô tả khung đánh giá đề xuất và cách tổ chức dữ liệu để triển khai trong repository. Các công thức là định nghĩa chuẩn hóa cho evaluation; không mặc định rằng tất cả metric đã được cài đặt hoặc xác minh trong code hiện tại.

---

## 1. Mục tiêu đánh giá

Evaluation cần trả lời được năm câu hỏi:

1. **Độ bao phủ:** Hệ thống đã kiểm thử được bao nhiêu API, role, session, object và trạng thái nghiệp vụ cần thiết?
2. **Độ chính xác:** Hệ thống có phát hiện đúng các lỗi bảo mật đã biết hay không, đồng thời có hạn chế cảnh báo sai không?
3. **Khả năng thực thi:** Test case được sinh ra có hợp lệ, chạy được và tạo ra bằng chứng có thể đánh giá không?
4. **Hiệu năng và chi phí:** Hệ thống cần bao nhiêu thời gian, tài nguyên máy, token và chi phí LLM để đạt chất lượng đó?
5. **Human-in-the-loop:** Cần bao nhiêu công sức con người để rà soát, sửa hoặc xác nhận kết quả?

Không nên gộp tất cả thành một điểm duy nhất ngay từ đầu. Cần báo cáo riêng từng nhóm metric, sau đó mới phân tích đánh đổi giữa chất lượng, thời gian, chi phí và mức độ tự động hóa.

## 2. Nguyên tắc và quy ước

### 2.1. Xác định đúng tập đối chiếu

Mỗi metric coverage cần có một tập mục tiêu (*expected set*) được xác định trước và một tập đã thực sự được kiểm thử (*tested set*).

- `Expected`: các phần tử thuộc phạm vi đánh giá, được xác định từ OpenAPI, inventory, access policy, state model, ground truth hoặc quy tắc đánh giá.
- `Tested`: các phần tử có bằng chứng thực thi hợp lệ trong run.
- Không xem một phần tử là đã kiểm thử chỉ vì nó xuất hiện trong test plan hoặc test được sinh ra nhưng chưa chạy.
- Phải cố định scope, phiên bản ứng dụng, cấu hình, dataset và ground truth giữa các lần so sánh.

### 2.2. Phân biệt đơn vị đếm

Không trộn lẫn các đơn vị sau:

- **API endpoint:** một operation/route, thường phân biệt theo HTTP method và path.
- **Test case:** một kịch bản kiểm thử có đầu vào và điều kiện cụ thể.
- **Request:** một HTTP request thực tế được gửi.
- **Finding:** một kết luận về lỗi bảo mật.
- **Vulnerability instance:** một lỗi cụ thể được xác định theo quy tắc ground truth.
- **RSO tuple:** một tổ hợp Role–Session–Object hợp lệ theo mô hình đánh giá.
- **State/transition:** trạng thái hoặc chuyển trạng thái nghiệp vụ.

Ví dụ, một test case có thể gửi nhiều request; nhiều test case có thể kiểm tra cùng một endpoint. Vì vậy không dùng số request thay cho số test case hoặc số endpoint.

### 2.3. Tránh mẫu số không hợp lệ

Nếu tập expected rỗng, coverage không được tự động ghi là 100%. Hãy ghi `N/A` hoặc trạng thái `not_applicable`, đồng thời báo cáo kích thước tập expected.

Nếu không có ground truth đủ tin cậy, không nên công bố Precision/Recall/F1 như kết quả đã được xác minh.

---

## 3. Nhóm metric độ bao phủ (Coverage)

Với tập expected \(E\) và tập tested \(T\):

\[
Coverage(E) = \frac{|E \cap T|}{|E|}
\]

Chỉ tính các phần tử có bằng chứng kiểm thử hợp lệ. Nếu \(E = \varnothing\), kết quả là `N/A`.

### 3.1. API Endpoint Coverage

Đo tỷ lệ endpoint thuộc phạm vi đã được thực thi kiểm thử.

\[
API\ Coverage =
\frac{|API_{tested} \cap API_{expected}|}
{|API_{expected}|}
\]

Trong đó endpoint nên được định danh bằng cặp `(HTTP method, normalized path)` hoặc operation ID ổn định.

**Ý nghĩa:** Cho biết mức độ bao phủ bề mặt API, nhưng không thể hiện endpoint đã được kiểm thử đủ role, session, object hay state hay chưa.

### 3.2. Role Coverage

\[
Role\ Coverage =
\frac{|R_{tested} \cap R_{expected}|}
{|R_{expected}|}
\]

Đo tỷ lệ role cần đánh giá đã xuất hiện trong các lần thực thi hợp lệ.

### 3.3. Session Coverage

\[
Session\ Coverage =
\frac{|S_{tested} \cap S_{expected}|}
{|S_{expected}|}
\]

Session cần được phân biệt theo danh tính/đặc tính có ý nghĩa đối với chính sách truy cập, không chỉ theo số lượng token hoặc cookie được tạo.

### 3.4. Object Coverage

\[
Object\ Coverage =
\frac{|O_{tested} \cap O_{expected}|}
{|O_{expected}|}
\]

Object được tính là tested khi có request thực tế kiểm tra quyền truy cập đối với object đó và có đủ bằng chứng để xác định kết quả.

### 3.5. Role–Session–Object (RSO) Coverage

RSO là metric quan trọng để đánh giá authorization theo ngữ cảnh. Một tuple có dạng:

\[
rso = (role, session, object)
\]

Đặt \(T_{RSO}^{expected}\) là tập tuple hợp lệ cần kiểm thử và \(T_{RSO}^{tested}\) là tập tuple đã được thực thi:

\[
RSO\ Coverage =
\frac{|T_{RSO}^{tested} \cap T_{RSO}^{expected}|}
{|T_{RSO}^{expected}|}
\]

**Lưu ý quan trọng:**

- Không mặc định lấy tích Descartes \(R \times S \times O\) làm tập expected. Nhiều tổ hợp role/session/object không hợp lệ hoặc không có ý nghĩa nghiệp vụ.
- Tập expected cần được suy ra từ access policy, quan hệ sở hữu object, session context và business rules.
- Phân biệt tuple đã được tạo trong test plan với tuple đã được thực thi.
- Nên lưu bằng chứng gắn với từng tuple: request, response, actor, object, expected decision và observed decision.

Có thể báo cáo thêm RSO coverage theo từng endpoint hoặc từng nhóm policy để tìm vùng thiếu bao phủ.

### 3.6. State Coverage

Với tập trạng thái nghiệp vụ \(Q\):

\[
State\ Coverage =
\frac{|Q_{tested} \cap Q_{expected}|}
{|Q_{expected}|}
\]

Đo tỷ lệ trạng thái nghiệp vụ cần kiểm thử đã được quan sát hoặc đi tới trong quá trình thực thi.

### 3.7. State Transition Coverage

Với tập chuyển trạng thái hợp lệ hoặc cần kiểm tra \(Tr\):

\[
Transition\ Coverage =
\frac{|Tr_{tested} \cap Tr_{expected}|}
{|Tr_{expected}|}
\]

Metric này quan trọng khi kiểm tra lỗi business logic, chẳng hạn bỏ qua bước phê duyệt, thực hiện hành động sai thứ tự hoặc chuyển trạng thái trái phép.

### 3.8. Các metric coverage nên báo cáo cùng nhau

| Metric | Đơn vị | Câu hỏi trả lời |
|---|---|---|
| API endpoint coverage | Endpoint | Đã chạm tới bao nhiêu API? |
| Role coverage | Role | Đã kiểm tra bao nhiêu vai trò? |
| Session coverage | Session context | Đã kiểm tra bao nhiêu ngữ cảnh phiên? |
| Object coverage | Object | Đã kiểm tra bao nhiêu tài nguyên? |
| RSO coverage | RSO tuple | Đã kiểm tra bao nhiêu tổ hợp quyền truy cập có ý nghĩa? |
| State coverage | Business state | Đã đi tới bao nhiêu trạng thái? |
| Transition coverage | State transition | Đã kiểm tra bao nhiêu chuyển trạng thái? |

Không nên lấy trung bình các coverage trên thành một coverage tổng nếu chưa có trọng số và lý do rõ ràng. Một hệ thống có API coverage cao nhưng RSO coverage thấp vẫn có thể bỏ sót phần lớn lỗi authorization.

---

## 4. Nhóm metric phát hiện lỗi (Detection Quality)

Nhóm này yêu cầu ground truth đáng tin cậy và quy tắc ghép finding với ground-truth instance được xác định trước.

### 4.1. Confusion matrix

| | Ground truth: Có lỗi | Ground truth: Không có lỗi |
|---|---:|---:|
| Hệ thống báo có lỗi | TP | FP |
| Hệ thống không báo lỗi | FN | TN |

- **TP (True Positive):** Phát hiện đúng một lỗi có trong ground truth.
- **FP (False Positive):** Báo lỗi nhưng ground truth không xác nhận.
- **FN (False Negative):** Lỗi có trong ground truth nhưng hệ thống bỏ sót.
- **TN (True Negative):** Trường hợp không có lỗi và hệ thống không báo lỗi.

Cần định nghĩa rõ đơn vị tính confusion matrix là vulnerability instance, policy violation, endpoint-case hay test case. Không thay đổi đơn vị giữa các lần chạy.

### 4.2. Precision

\[
Precision = \frac{TP}{TP + FP}
\]

Tỷ lệ finding được hệ thống báo ra thực sự đúng.

**Ý nghĩa:** Precision cao đồng nghĩa ít cảnh báo sai hơn.

### 4.3. Recall

\[
Recall = \frac{TP}{TP + FN}
\]

Tỷ lệ lỗi có trong ground truth được hệ thống phát hiện.

**Ý nghĩa:** Recall cao đồng nghĩa ít bỏ sót lỗi hơn.

### 4.4. F1-score

\[
F1 = 2 \times \frac{Precision \times Recall}{Precision + Recall}
\]

F1 là trung bình điều hòa giữa Precision và Recall. Nếu một thành phần bằng 0 thì F1 bằng 0; nếu mẫu số không xác định thì ghi `N/A`.

### 4.5. Specificity và False Positive Rate

\[
Specificity = \frac{TN}{TN + FP}
\]

\[
FPR = \frac{FP}{FP + TN} = 1 - Specificity
\]

Specificity đo khả năng nhận diện đúng trường hợp không có lỗi; FPR đo tỷ lệ trường hợp sạch bị báo nhầm.

### 4.6. Detection Rate theo loại lỗi

Có thể báo cáo Recall riêng cho từng nhóm lỗi, ví dụ:

- BOLA/IDOR
- Broken Function Level Authorization
- Role/permission violation
- Session-context violation
- Business logic/state-transition violation

Với từng nhóm \(v\):

\[
Recall_v = \frac{TP_v}{TP_v + FN_v}
\]

Không nên chỉ báo cáo F1 tổng nếu hệ thống có thể phát hiện tốt một loại lỗi nhưng bỏ sót hoàn toàn loại khác.

### 4.7. Quy tắc ghép finding với ground truth

Cần xây dựng quy tắc matching ổn định, có thể dựa trên:

- Application/target
- Vulnerability category
- Endpoint hoặc operation
- Actor/role/session
- Object hoặc object relation
- Điều kiện/state liên quan
- Evidence hoặc trace liên quan

Một ground-truth instance không nên được tính TP nhiều lần chỉ vì hệ thống tạo nhiều finding trùng lặp. Nên báo cáo thêm số finding trùng lặp nếu điều này ảnh hưởng trải nghiệm phân tích.

---

## 5. Nhóm metric chất lượng thực thi và sinh test

Các metric này đánh giá pipeline từ test generation đến execution, không thay thế detection metrics.

### 5.1. Test Generation Validity Rate

\[
Generation\ Validity =
\frac{N_{valid\ generated}}{N_{generated}}
\]

Test được xem là hợp lệ khi đáp ứng schema/format, có đủ trường cần thiết và thỏa các ràng buộc tối thiểu để có thể đưa vào execution.

### 5.2. Test Execution Rate

\[
Execution\ Rate =
\frac{N_{executed}}{N_{generated}}
\]

Cần định nghĩa rõ `executed`: test đã thực sự bắt đầu chạy hay đã hoàn thành. Khuyến nghị tách thêm `completed`.

### 5.3. Test Completion Rate

\[
Completion\ Rate =
\frac{N_{completed}}{N_{started}}
\]

### 5.4. Pass/Fail/Skip Rate

\[
Pass\ Rate = \frac{N_{passed}}{N_{completed}}
\]

\[
Fail\ Rate = \frac{N_{failed}}{N_{completed}}
\]

\[
Skip\ Rate = \frac{N_{skipped}}{N_{generated}}
\]

Pass/fail của test runner không đồng nghĩa với có/không có vulnerability. Một test có thể chạy thành công nhưng kết luận rằng ứng dụng có lỗi; vì vậy cần phân biệt **execution status** và **security verdict**.

### 5.5. Ground Truth Coverage

\[
GroundTruth\ Coverage =
\frac{N_{GT\ instances\ with\ executable\ tests}}
{N_{GT\ instances\ in\ scope}}
\]

Đo tỷ lệ lỗi đã biết có ít nhất một test thực thi được để kiểm tra.

### 5.6. Violation Detection Rate

\[
Violation\ Detection\ Rate =
\frac{N_{violations\ detected}}
{N_{violations\ exercised}}
\]

Metric này chỉ có ý nghĩa khi mẫu số là các vi phạm đã thực sự được kích hoạt/kiểm tra, không phải toàn bộ lỗi tồn tại trong ứng dụng.

---

## 6. Nhóm metric hiệu năng hệ thống

Cần đo hiệu năng ở cả cấp toàn pipeline và từng module để xác định bottleneck.

### 6.1. End-to-End Execution Time

\[
T_{total} = t_{finish} - t_{start}
\]

Đo thời gian từ khi bắt đầu một run đến khi hoàn thành toàn bộ pipeline theo định nghĩa thống nhất.

Nên tách thời gian theo stage:

- Parse/normalize input
- Inventory/OpenAPI processing
- Inference hoặc policy analysis
- Test generation
- Test execution
- Proxy/gateway capture và processing
- Evaluation
- Report generation

Tổng thời gian các stage có thể không bằng wall-clock time nếu pipeline chạy song song. Cần lưu cả wall-clock và thời gian từng stage.

### 6.2. Average Test Generation Time

\[
Avg\ Generation\ Time =
\frac{T_{generation}}{N_{generated}}
\]

Nên báo cáo thêm median và P95 nếu thời gian sinh test có phân phối lệch.

### 6.3. Average Test Execution Time

\[
Avg\ Execution\ Time =
\frac{T_{execution}}{N_{completed}}
\]

Cần loại trừ hoặc báo riêng test chưa hoàn thành để tránh làm sai lệch kết quả.

### 6.4. Throughput

\[
Test\ Throughput =
\frac{N_{completed}}{T_{execution}}
\]

Có thể biểu diễn bằng tests/second hoặc tests/minute. Nếu đánh giá gateway/proxy, có thể đo request throughput riêng:

\[
Request\ Throughput =
\frac{N_{requests}}{T_{measurement}}
\]

### 6.5. Gateway/Proxy Overhead

Đo thời gian xử lý khi request đi qua gateway/proxy so với đường chạy đối chứng tương đương.

\[
Gateway\ Overhead_{abs} =
T_{with\ gateway} - T_{baseline}
\]

\[
Gateway\ Overhead_{\%} =
\frac{T_{with\ gateway} - T_{baseline}}
{T_{baseline}} \times 100\%
\]

Để so sánh hợp lệ, cần giữ nguyên ứng dụng, endpoint, payload, network condition và số lần lặp. Nên báo cáo P50/P95/P99 latency thay vì chỉ dùng trung bình.

### 6.6. Latency Percentiles

- **P50:** độ trễ trung vị.
- **P95:** 95% request có độ trễ không vượt quá giá trị này.
- **P99:** 99% request có độ trễ không vượt quá giá trị này.

Nên đo riêng:
- Request đi qua proxy/gateway.
- Thời gian xử lý nội bộ gateway.
- Thời gian response end-to-end.
- Thời gian một test case hoàn tất.

### 6.7. Resource Consumption

Các metric tối thiểu:

- CPU time hoặc CPU utilization.
- Peak memory (MB).
- Average memory (MB), nếu có thể đo ổn định.
- Disk I/O hoặc dung lượng artifact sinh ra, nếu đây là bottleneck.
- Số process/worker đồng thời, nếu cần đánh giá scalability.

Cần ghi rõ công cụ, phạm vi process/container và cách lấy mẫu.

### 6.8. Reliability

\[
Timeout\ Rate = \frac{N_{timeout}}{N_{started}}
\]

\[
Retry\ Rate = \frac{N_{retry}}{N_{started}}
\]

Có thể bổ sung crash rate, error rate và tỷ lệ run hoàn tất. Retry phải được thống kê riêng vì retry có thể làm tăng chi phí và thời gian nhưng che khuất lỗi không ổn định.

---

## 7. Nhóm metric dành cho LLM

Khi LLM tham gia inference, generation, repair hoặc analysis, cần đo cả chi phí lẫn chất lượng đầu ra.

### 7.1. LLM Call Count

\[
LLM\ Calls = \text{số lần gọi model trong một run}
\]

Nên phân loại theo mục đích: inference, test generation, test repair, triage, summarization hoặc report generation.

### 7.2. Token Consumption

\[
Total\ Tokens = Input\ Tokens + Output\ Tokens
\]

Báo cáo riêng input tokens và output tokens vì đơn giá có thể khác nhau.

### 7.3. Average Tokens per Test

\[
Tokens/Test =
\frac{Total\ Tokens}{N_{generated}}
\]

Nếu một LLM call phục vụ nhiều test hoặc một test cần nhiều call, cần ghi rõ quy tắc phân bổ. Tốt nhất lưu token ở cấp call và liên kết call với stage/test liên quan.

### 7.4. LLM Cost

\[
LLM\ Cost =
\sum_{m \in Models}
\left(
InputTokens_m \times InputPrice_m +
OutputTokens_m \times OutputPrice_m
\right)
\]

Đơn giá phải gắn với model, thời điểm và cấu hình giá được dùng. Nếu nhà cung cấp có caching, batch hoặc pricing khác nhau, cần lưu metadata tương ứng.

### 7.5. LLM Latency

Báo cáo:
- Average latency per call.
- Median/P95 latency.
- Total cumulative LLM latency.
- End-to-end wall-clock time của pipeline.

Không cộng đơn giản latency của các call chạy song song để suy ra wall-clock time.

### 7.6. Valid Generation Rate

\[
Valid\ Generation\ Rate =
\frac{N_{valid\ generated}}{N_{generated}}
\]

Định nghĩa validity phải kiểm tra được, ví dụ parse được, đúng schema, có endpoint/actor/object cần thiết và đáp ứng ràng buộc của test template.

### 7.7. Regeneration/Repair Rate

\[
Regeneration\ Rate =
\frac{N_{regenerated\ or\ repaired\ outputs}}
{N_{generated\ outputs}}
\]

Nên ghi riêng số lần retry, repair và regenerate. Một output được sửa nhiều lần có thể làm tăng token, latency và chi phí đáng kể.

### 7.8. Cost per Valid Test

\[
Cost\ per\ Valid\ Test =
\frac{Total\ LLM\ Cost}{N_{valid\ generated}}
\]

### 7.9. Cost per Detected Vulnerability

\[
Cost\ per\ Detected\ Vulnerability =
\frac{Total\ LLM\ Cost}{N_{TP}}
\]

Chỉ tính khi có ground truth đủ tin cậy và \(N_{TP} > 0\). Nên gọi rõ đây là LLM cost per TP nếu chưa bao gồm chi phí hạ tầng và nhân công.

### 7.10. LLM Contribution

Để xác định LLM thực sự cải thiện hệ thống, so sánh cùng pipeline có và không có LLM:

- Chênh lệch RSO/state coverage.
- Chênh lệch Recall/F1.
- Chênh lệch valid generation rate.
- Chênh lệch execution time.
- Chênh lệch token/cost.
- Chênh lệch số lần cần con người sửa.

Không kết luận LLM tốt hơn chỉ vì sinh được nhiều test hơn; cần xem số test hợp lệ, test thực thi được và lỗi được phát hiện.

---

## 8. Nhóm metric Human-in-the-Loop

Khi con người tham gia review, sửa test, xác nhận finding hoặc bổ sung ground truth, cần đo khối lượng và tác động của phần can thiệp đó.

### 8.1. Human Intervention Rate

\[
Intervention\ Rate =
\frac{N_{items\ requiring\ human\ intervention}}
{N_{items\ reviewed}}
\]

Cần xác định rõ item là test case, finding hay inference result.

### 8.2. Human Review Time

\[
Total\ Review\ Time =
\sum_i ReviewTime_i
\]

\[
Avg\ Review\ Time =
\frac{Total\ Review\ Time}{N_{items\ reviewed}}
\]

Có thể báo cáo median/P95 để phản ánh các trường hợp cần phân tích lâu.

### 8.3. Correction Rate

\[
Correction\ Rate =
\frac{N_{items\ corrected\ by\ human}}
{N_{items\ reviewed}}
\]

### 8.4. Rejection Rate

\[
Rejection\ Rate =
\frac{N_{items\ rejected}}
{N_{items\ reviewed}}
\]

Cần tách lý do reject: sai endpoint, sai role/session/object, sai state, test không hợp lệ, finding sai hoặc thiếu evidence.

### 8.5. Human Acceptance Rate

\[
Acceptance\ Rate =
\frac{N_{items\ accepted}}
{N_{items\ reviewed}}
\]

Acceptance không nhất thiết đồng nghĩa với ground-truth correctness. Nếu có thể, cần kiểm chứng độc lập một phần kết quả.

### 8.6. Human Agreement

Khi có từ hai reviewer trở lên, đo mức độ đồng thuận về phân loại finding hoặc tính hợp lệ của test. Có thể sử dụng Cohen's Kappa cho hai reviewer hoặc Fleiss' Kappa cho nhiều reviewer, tùy thiết kế đánh giá.

Không nên chỉ báo cáo phần trăm đồng thuận khi dữ liệu mất cân bằng mạnh mà không giải thích hạn chế.

### 8.7. Automation Rate

Một định nghĩa có thể sử dụng:

\[
Automation\ Rate =
1 -
\frac{N_{items\ requiring\ human\ intervention}}
{N_{items\ in\ scope}}
\]

Cần công bố rõ đơn vị item và điều kiện được xem là “cần can thiệp”. Automation rate cao không đồng nghĩa chất lượng cao.

### 8.8. Validated Findings per Human Hour

\[
Validated\ Findings/HumanHour =
\frac{N_{validated\ findings}}
{Total\ Human\ Review\ Hours}
\]

Đây là metric hữu ích để đo năng suất phân tích, nhưng không nên dùng riêng vì có thể khuyến khích ưu tiên số lượng hơn độ chính xác.

---

## 9. Đánh giá đánh đổi giữa tự động hóa, LLM và con người

### 9.1. Ba cấu hình thực nghiệm

Nên thiết kế tối thiểu ba cấu hình:

| Cấu hình | Mô tả | Mục tiêu |
|---|---|---|
| Fully automated | Pipeline tự động, không có LLM hoặc không có human review tùy baseline được định nghĩa | Đo năng lực nền và chi phí cơ bản |
| LLM-assisted | LLM tham gia inference/generation/repair; human review được giới hạn hoặc loại bỏ theo protocol | Đo lợi ích và chi phí tăng thêm của LLM |
| Human-assisted | Con người thực hiện hoặc hỗ trợ các bước tương ứng, không dùng LLM ở các bước đang so sánh | Đo chất lượng và công sức thủ công |

Nếu hệ thống thực tế kết hợp cả người và LLM, nên bổ sung cấu hình **LLM + Human** để đo hiệu quả của review sau LLM. Không nên gọi một cấu hình “fully automated” nếu vẫn có người chuẩn bị dữ liệu hoặc sửa kết quả mà không ghi nhận.

### 9.2. Điều kiện so sánh công bằng

Giữa các cấu hình cần giữ cố định:

- Cùng ứng dụng/target và phiên bản.
- Cùng OpenAPI, HAR, inventory và dữ liệu đầu vào.
- Cùng API scope và expected RSO/state/transition set.
- Cùng ground truth và quy tắc matching.
- Cùng môi trường, cấu hình gateway/proxy và giới hạn tài nguyên.
- Cùng timeout, retry policy và số lần lặp.
- Cùng tiêu chí valid test và tiêu chí finding.

Nếu một cấu hình được phép xem ground truth hoặc được cung cấp thêm thông tin mà cấu hình khác không có, phải ghi rõ vì đây không còn là so sánh trực tiếp.

### 9.3. Bảng so sánh kết quả

| Nhóm | Metric chính |
|---|---|
| Coverage | API, Role, Session, Object, RSO, State, Transition |
| Detection | TP, FP, FN, TN, Precision, Recall, F1, FPR |
| Generation/execution | Valid generation, execution, completion, skip |
| Performance | End-to-end time, stage time, throughput, P95 latency |
| Resource | CPU, peak memory |
| LLM | Calls, input/output tokens, cost, latency, regeneration |
| Human | Intervention rate, review time, correction/rejection rate |
| Trade-off | Cost per valid test, cost per TP, validated findings/hour |

### 9.4. Phân tích trade-off

Nên sử dụng các biểu đồ/bảng sau:

1. **F1 vs. Total Cost:** chất lượng phát hiện đổi lại bao nhiêu chi phí.
2. **Recall vs. Execution Time:** phát hiện thêm lỗi có làm pipeline chậm đáng kể không.
3. **RSO Coverage vs. Test Generation Cost:** mở rộng coverage cần bao nhiêu tài nguyên.
4. **Automation Rate vs. F1:** tự động hóa cao có làm giảm độ chính xác không.
5. **LLM Cost vs. Valid Test Count:** chi phí tăng thêm có tạo ra test hợp lệ tương xứng không.
6. **Validated Findings vs. Human Hours:** năng suất phân tích thủ công hoặc review-assisted.

Không nên gộp các đại lượng khác đơn vị thành một điểm tổng hợp tùy tiện. Nếu cần một composite score, phải công bố cách chuẩn hóa, trọng số, phân tích độ nhạy và vẫn giữ các metric thành phần trong báo cáo.

### 9.5. Metric hiệu quả tổng hợp (chỉ dùng bổ trợ)

Có thể sử dụng một số tỷ số để hỗ trợ so sánh:

\[
F1\ per\ Cost = \frac{F1}{TotalCost}
\]

\[
Recall\ per\ Hour = \frac{Recall}{WallClockHours}
\]

\[
ValidatedFindings\ per\ HumanHour =
\frac{N_{validated\ findings}}{HumanHours}
\]

Các tỷ số này phụ thuộc cách định nghĩa cost/time và có thể gây hiểu nhầm khi mẫu số rất nhỏ. Không dùng chúng thay cho F1, Recall, chi phí tuyệt đối hoặc thời gian tuyệt đối.

---

## 10. Thiết kế thí nghiệm đề xuất

### Experiment 1 — Baseline Coverage and Detection

**Mục tiêu:** Xác định mức coverage và detection quality hiện tại.

- Chạy trên các ứng dụng/target trong scope.
- Thu thập API/RSO/state/transition coverage.
- So sánh finding với ground truth.
- Báo cáo TP/FP/FN/TN, Precision, Recall, F1 và FPR.
- Phân tích theo từng loại vulnerability và từng ứng dụng.

### Experiment 2 — Runtime and Resource Evaluation

**Mục tiêu:** Đo hiệu năng pipeline và overhead của gateway/proxy.

- Chạy cùng workload nhiều lần.
- Đo end-to-end time và thời gian từng stage.
- Đo throughput, P50/P95/P99 latency.
- Đo CPU, peak memory, timeout và retry.
- So sánh có gateway/proxy và baseline không qua gateway/proxy trong điều kiện tương đương.

### Experiment 3 — LLM Cost and Quality

**Mục tiêu:** Đo phần chất lượng tăng thêm so với chi phí LLM.

- Ghi model, cấu hình, token, số call, latency và chi phí.
- Đo valid generation rate và regeneration rate.
- So sánh coverage/detection khi bật và tắt LLM.
- Tính cost per valid test và cost per TP.
- Phân tích riêng từng tác vụ LLM.

### Experiment 4 — Human Intervention

**Mục tiêu:** Đo công sức con người và tác động của review.

- Ghi thời gian review theo item.
- Ghi accepted/corrected/rejected và lý do.
- Đo intervention rate và correction rate.
- Nếu có nhiều reviewer, đo agreement.
- So sánh kết quả trước và sau human review.

### Experiment 5 — Ablation Study

**Mục tiêu:** Xác định thành phần nào đóng góp vào chất lượng.

Có thể lần lượt tắt hoặc thay thế:

- RSO inference.
- Business-state inference.
- LLM-based generation/repair.
- Human review.
- Gateway/proxy capture hoặc một bước normalization (chỉ khi thiết kế thử nghiệm vẫn bảo toàn tính hợp lệ).

Mỗi lần chỉ thay đổi một thành phần chính, giữ các yếu tố khác cố định. So sánh coverage, detection quality, execution time và cost.

### Experiment 6 — Scalability

**Mục tiêu:** Đo hệ thống khi quy mô đầu vào tăng.

Tăng dần:
- Số endpoint.
- Số role/session/object.
- Số RSO tuple expected.
- Số state/transition.
- Số test case và request.
- Số worker hoặc mức concurrency.

Theo dõi thời gian, memory, throughput, lỗi và tỷ lệ timeout. Cần mô tả rõ workload thay vì chỉ báo cáo một con số tổng.

---

## 11. Schema dữ liệu evaluation đề xuất

Schema dưới đây là cấu trúc tham khảo để lưu kết quả mỗi run. Có thể chia thành nhiều file JSON theo run hoặc lưu vào database. Đây **không phải khẳng định về schema hiện tại của repository**.

```json
{
  "schema_version": "1.0",
  "run_id": "example-run",
  "target": {
    "application": "example-app",
    "version": "commit-or-build-id",
    "environment": "evaluation"
  },
  "configuration": {
    "mode": "automated",
    "llm_enabled": false,
    "human_review_enabled": false,
    "gateway_enabled": true
  },
  "scope": {
    "api_expected": 0,
    "role_expected": 0,
    "session_expected": 0,
    "object_expected": 0,
    "rso_expected": 0,
    "state_expected": 0,
    "transition_expected": 0,
    "ground_truth_instances": 0
  },
  "coverage": {
    "api_tested": 0,
    "role_tested": 0,
    "session_tested": 0,
    "object_tested": 0,
    "rso_tested": 0,
    "state_tested": 0,
    "transition_tested": 0
  },
  "detection": {
    "tp": 0,
    "fp": 0,
    "fn": 0,
    "tn": 0,
    "precision": null,
    "recall": null,
    "f1": null,
    "specificity": null,
    "false_positive_rate": null,
    "matching_policy_version": "v1"
  },
  "execution": {
    "generated": 0,
    "valid_generated": 0,
    "started": 0,
    "completed": 0,
    "executed": 0,
    "passed": 0,
    "failed": 0,
    "skipped": 0,
    "timeout": 0,
    "retry": 0
  },
  "performance": {
    "started_at": null,
    "finished_at": null,
    "wall_clock_ms": null,
    "stage_duration_ms": {
      "parse": null,
      "inference": null,
      "generation": null,
      "execution": null,
      "evaluation": null,
      "report": null
    },
    "throughput_tests_per_second": null,
    "latency_p50_ms": null,
    "latency_p95_ms": null,
    "latency_p99_ms": null,
    "cpu_time_ms": null,
    "peak_memory_mb": null
  },
  "gateway": {
    "enabled": true,
    "baseline_latency_p95_ms": null,
    "gateway_latency_p95_ms": null,
    "overhead_absolute_ms": null,
    "overhead_percent": null
  },
  "llm": {
    "enabled": false,
    "provider": null,
    "model": null,
    "call_count": 0,
    "input_tokens": 0,
    "output_tokens": 0,
    "total_tokens": 0,
    "cost": null,
    "currency": null,
    "total_latency_ms": 0,
    "regeneration_count": 0,
    "repair_count": 0
  },
  "human": {
    "enabled": false,
    "items_reviewed": 0,
    "items_accepted": 0,
    "items_corrected": 0,
    "items_rejected": 0,
    "intervention_count": 0,
    "review_time_seconds": 0,
    "reviewer_count": 0
  },
  "artifacts": {
    "trace": null,
    "ground_truth": null,
    "evaluation_report": null
  }
}
```

### 11.1. Quy tắc lưu dữ liệu

- Lưu raw counts trước, sau đó mới tính tỷ lệ. Không chỉ lưu Precision/Recall hoặc coverage đã tính.
- Lưu `null`/`N/A` khi không đủ dữ liệu; không tự động đổi thành 0.
- Lưu `schema_version`, phiên bản ứng dụng, commit/build ID và cấu hình run.
- Lưu model/provider/pricing metadata khi có LLM.
- Lưu thời gian review và số reviewer khi có human-in-the-loop.
- Lưu stage timing để phân biệt bottleneck.
- Giữ liên kết từ metric về trace, test result, ground truth và report.
- Không ghi API key, access token, cookie hoặc secret vào evaluation artifact.

---

## 12. Cấu trúc báo cáo HTML đề xuất

Một evaluation report nên có các phần:

1. **Run Overview**
   - Run ID, target, version, thời điểm, cấu hình.
   - Trạng thái run và số test generated/executed/completed.

2. **Coverage**
   - API, Role, Session, Object, RSO, State, Transition.
   - Expected/tested counts và tỷ lệ.
   - Bảng các phần tử còn thiếu.

3. **Detection Quality**
   - TP/FP/FN/TN.
   - Precision, Recall, F1, Specificity, FPR.
   - Breakdown theo vulnerability category và application.
   - Finding đối chiếu ground truth.

4. **Execution Quality**
   - Valid generation, execution, completion, pass/fail/skip.
   - Timeout/retry và lỗi thực thi.

5. **Performance**
   - End-to-end duration.
   - Stage duration.
   - Throughput và latency percentiles.
   - CPU/peak memory.
   - Gateway overhead.

6. **LLM Usage**
   - Model, call count, tokens, cost, latency.
   - Valid generation và regeneration/repair.
   - Cost per valid test và cost per TP.

7. **Human-in-the-Loop**
   - Items reviewed/accepted/corrected/rejected.
   - Intervention rate và review time.
   - Reviewer agreement nếu có.

8. **Trade-off Comparison**
   - So sánh automated, LLM-assisted, human-assisted và LLM + Human.
   - Chất lượng, thời gian, chi phí, resource và human effort.

9. **Evidence and Artifacts**
   - Trace, test suite, ground truth, raw metrics và log liên quan.

---

## 13. Thứ tự ưu tiên triển khai

### P0 — Cần có để evaluation có ý nghĩa

1. Chuẩn hóa expected/tested set và đơn vị đếm.
2. Lưu raw counts cho API/Role/Session/Object/RSO/State/Transition.
3. Lưu TP/FP/FN/TN theo một matching policy có version.
4. Phân biệt generated, valid, started, completed, executed, passed, failed và skipped.
5. Gắn metric với run ID, target version, configuration và artifact.

### P1 — Đánh giá hiệu năng và chi phí

1. End-to-end duration và stage duration.
2. Throughput, P50/P95/P99 latency.
3. CPU và peak memory.
4. Gateway/proxy overhead.
5. LLM calls, tokens, cost, latency và regeneration.
6. Human review count, intervention và review time.

### P2 — Đánh giá chuyên sâu và nghiên cứu

1. So sánh automated/LLM-assisted/human-assisted/LLM + Human.
2. Ablation study.
3. Scalability study.
4. Breakdown theo vulnerability category, endpoint và application.
5. Phân tích trade-off và độ ổn định qua nhiều lần chạy.

---

## 14. Bộ metric tối thiểu nên xuất hiện trong kết quả đồ án

Nếu cần một bộ metric gọn nhưng đủ chứng minh chất lượng và chi phí của hệ thống, nên ưu tiên:

| Nhóm | Metric tối thiểu |
|---|---|
| Coverage | API Coverage, RSO Coverage, State Coverage, Transition Coverage |
| Detection | TP, FP, FN, Precision, Recall, F1 |
| Execution | Valid Generation Rate, Execution Rate, Completion Rate |
| Performance | End-to-End Time, Throughput, P95 Latency, Peak Memory |
| Gateway | P95 Gateway Overhead |
| LLM | Calls, Tokens, Cost, Valid Generation Rate, Cost per Valid Test |
| Human | Intervention Rate, Total Review Time, Correction Rate |
| Trade-off | F1 vs Cost, Recall vs Time, Validated Findings per Human Hour |

Nếu ground truth không đầy đủ hoặc chưa được xác minh, phải ghi rõ giới hạn và tránh trình bày detection metrics như kết quả tuyệt đối.

## 15. Kết luận

Một evaluation đầy đủ không chỉ chứng minh hệ thống phát hiện được lỗi bảo mật, mà còn cần cho thấy:

- Hệ thống bao phủ được những API, role, session, object, RSO và business state nào.
- Kết quả phát hiện chính xác đến đâu so với ground truth.
- Test sinh ra có hợp lệ và thực thi được không.
- Hệ thống mất bao nhiêu thời gian và tài nguyên.
- Gateway/proxy tạo ra overhead bao nhiêu.
- LLM tiêu thụ bao nhiêu token/chi phí để tạo ra giá trị tăng thêm nào.
- Con người cần can thiệp bao nhiêu và phần review cải thiện kết quả ra sao.

**Nguyên tắc kết luận:** So sánh các cấu hình trên cùng scope và ground truth; báo cáo đồng thời chất lượng, coverage, thời gian, tài nguyên, chi phí LLM và công sức con người. Không dùng một con số tổng hợp để che khuất các đánh đổi giữa những nhóm metric này.
