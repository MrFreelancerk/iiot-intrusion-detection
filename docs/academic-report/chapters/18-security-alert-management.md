# Chapter 18. Security Alert Management

## 18.1 From a prediction to an alert

Three things must be distinguished in the application: a prediction, a detection and an alert.

A **prediction** is the output of the two-stage rule for one record. A **detection** is the stored form of that prediction. Every analysed record becomes a detection in the database, whether it was judged normal, unclassified or a suspected intrusion. An **alert** is a message that draws the attention of the operator to new flagged detections. Alerts are produced in the browser and are not stored on the server.

Suspicious activity therefore becomes visible in two steps. The server stores a detection with the traffic status ANOMALY. A page that is open in a browser notices the new detection at its next request and raises an alert. Figure 7.11 in Chapter 7 shows the procedure.

## 18.2 Generation of alerts

The function `raiseAnomalyAlerts` in `frontend/assets/js/common.js` is called after every refresh of the dashboard and of the monitoring page. It receives the newest records that the page has loaded: the 10 newest records of all sources on the dashboard, and the latest 60 live records on the monitoring page. It works as follows.

1. It remembers the highest record number it has seen.
2. On the first call after a page is opened it only stores this number. Opening a page never raises an alert for old records.
3. On every later call it selects the records with a higher number and the traffic status ANOMALY. If there are none, nothing happens.
4. For the selected records it builds one summary: the number of anomalies, the categories that the classifier named and the number of suspected attacks among them.

The condition for an alert is thus the traffic status alone. An unclassified anomaly raises an alert as well as a suspected intrusion; a normal record never does. There is no severity level and no threshold on the confidence.

## 18.3 Delivery of notifications

The summary is shown in three places at once.

1. **Alert banner.** A red banner on the page, for example "12 new anomalies detected · latest 13 Dec 2026, 14:04:36 IST · category: DOS · 12 suspected attacks", with the button "Dismiss". The banner is replaced by the next alert and hidden by the button.
2. **Toast message.** A short message in a corner of the window, "New anomalies detected: 12", which disappears by itself.
3. **Notification bell.** The bell in the top bar counts unread alerts, up to "99+". A click opens the list of the last 20 summaries with their times. "Mark all read" sets the counter to zero.

![Figure 18.1 Alert banner, toast message and notification list during the simulated port scan](../figures/screenshots/26-alert-banner-toast-and-notifications.png)

Figure 18.1 was taken during the port scan of the documented run with the notification list opened. The list shows one summary for each refresh of the page, such as "14 anomalies · DOS · 14 suspected attacks" at 14:04:37. The banner is visible at the top of the table "Latest packet batches", and the toast message in the lower right corner.

![Figure 18.2 Live card with the note on the running simulated attack](../figures/screenshots/25-monitoring-attack-card.png)

Figure 18.2 shows the live card during the same attack. The note under the card is not an alert of the detector. It comes from the simulator and says what the simulator is sending, and it adds that what the model makes of this traffic is shown in the charts. The application thus keeps the statement of the test environment apart from the prediction of the model.

The notifications are delivered inside the browser only. The application sends no e-mail, no text message and no message to another system, and it plays no sound. An alert is raised only while the dashboard or the monitoring page is open in a browser. If no page is open, the detections are stored as usual and can be found later, but nobody is notified.

## 18.4 Displayed information and investigation

An alert tells the operator how many anomalies are new and which categories were named. The details are reached in three steps.

1. The list "Recent detection alerts" on the dashboard shows the ten newest flagged records with category, source and destination address, protocol, confidence, kind of source and time. It can be restricted to attacks or to unclassified anomalies.
2. The page Detection and History lists all detections and can be filtered by status and category (Section 16.4).
3. The panel "Selected record" shows the evidence for one detection: the sentence that explains the status, the reconstruction error, the threshold and where it came from, the ratio of the two, the confidence, the eight class probabilities, the addresses, the protocol and the time (Figures 16.6 and 16.8).

On the monitoring page the device cards and the chart of suspected attacks per device additionally show which device the flagged windows came from.

## 18.5 Storage of events and alerts

Detections are stored permanently in the table `detections` of the SQLite database, with all fields of Table 15.2, until the database file is removed. The export as a CSV file preserves them outside the application.

Alerts are stored in the local storage of the browser under two keys: the list of the last 20 summaries and the number of unread alerts. They belong to one browser on one computer. Another user, or the same user in another browser, has a separate list. Clearing the data of the browser removes them. The database has no table for alerts.

## 18.6 Alert lifecycle: implemented and not implemented

Table 18.1 separates the functions of alert management that the application provides from those that it does not provide.

**Table 18.1** Functions of alert management and their status

| Function | Status | Detail |
|---|---|---|
| Generation of an alert for new anomalies | Implemented | In the browser, at every refresh of the dashboard or monitoring page |
| Banner, toast message and bell counter | Implemented | Section 18.3 |
| Notification list | Implemented | Last 20 summaries, in the browser |
| Dismissing the banner | Implemented | Hides the banner until the next alert; nothing is recorded |
| Marking notifications as read | Implemented | Resets the counter for this browser; applies to all notifications at once |
| Summarising the anomalies of one refresh | Implemented | One alert per refresh, however many anomalies it brought |
| Grouping of attack records into attack events | Implemented for counting only | The dashboard card "Detected attack events" (Table 17.2); the events are not listed or managed individually |
| Inspection of the evidence for a detection | Implemented | Panel "Selected record" |
| Acknowledgement of a single alert by a named user | Not implemented | Possible enhancement |
| Status of an alert such as open, in progress, resolved | Not implemented | Possible enhancement |
| Comments, assignment to a person, severity levels | Not implemented | Possible enhancement |
| Storage of alerts on the server and a shared alert history | Not implemented | Possible enhancement |
| Notification by e-mail, text message or another system | Not implemented | Possible enhancement |
| Suppression rules, for example during the learning period | Not implemented | Possible enhancement |
| Marking a detection as a false alarm | Not implemented | Possible enhancement |

The lifecycle that exists is therefore short: an alert appears, the operator looks at the detections, and the operator dismisses the banner or marks the notifications as read. Whether a suspected intrusion was a real attack is not recorded anywhere in the application.

## 18.7 Observation from the documented run

During the learning period of the documented run the page raised an alert at almost every refresh, because all windows are still flagged against the threshold of the bundle while the limits are being learned (Section 14.6). The bell counted 11 unread alerts after 25 seconds of learning and 89 when learning had ended. The page holds back its anomaly rate and its count of suspected attacks during learning, but it does not hold back the alerts. An operator learns to ignore alerts that are raised constantly, so this behaviour weakens the alerts that matter. Suppressing alerts during the learning period is a small and useful enhancement.

## 18.8 A prediction is not a confirmed attack

The application avoids the word "attack" without qualification. The stored status is "Suspected intrusion", the pages say "Suspected attack", and the third outcome is called "Unclassified anomaly requiring investigation". The detection page states that the confidence is not proof that a prediction is correct and that correctness is never claimed for live traffic without labels.

The measurements justify this caution. On the benchmark the two-stage system reported 6.65 per cent of the benign test records as suspected intrusions (Section 19.4). In the test environment the detector flagged the traffic of the simulated attacker reliably but mostly gave it the name of another category (Section 14.7), and it named normal simulated traffic DDOS and MALWARE before the limits were learned. An alert of this system is a reason to look, and the decision remains with the operator.
