# Part C. Before the Submission and the Viva

This part collects the decisions that only the students, their guide or the client can take, the work that is still open, and the statements that must not be made. Each point should be settled before the report is submitted and the viva is held.

## C.1 Statements that must not be made without further evidence

1. That the system was validated on IIoT devices or in an industrial network.
2. That live feature extraction reproduces the training representation.
3. That the reported metrics hold for unseen capture sessions or for real networks.
4. That the category names for captured traffic are reliable.
5. That the system outperforms published methods on CICIoT2023.
6. That the models were trained on Google Colab, unless the output of such a run is kept.

## C.2 Information to provide

Table C.1 lists the information that is still missing, the reason why each item is needed and the person who can provide it.

**Table C.1** Missing information

| No. | Item | Why it is needed | Who can provide it |
|---|---|---|---|
| 1 | The original abstract and requirement document of the client | The report could only use the review written by the project team. The abstract of Chapter 1 was written from the implementation, not from the client's abstract | Client or project lead |
| 2 | Written record of the client's agreement that "71 features" was a mistake and that 46 is correct | The correction is recorded in the review only | Client |
| 3 | Report format of the college: template, chapter order, citation style, page limits, font and margins | The chapters follow a common order; the college format takes precedence | Guide |
| 4 | Names and register numbers of the students, name of the guide, department, college, university and academic year; certificate, declaration and acknowledgement pages | Not present in the project folder; the front matter leaves them out | Students |
| 5 | Exact spelling of the title | The report writes "Deep Learning Based"; the About page of the application writes "Deep Learning-Based" | Guide or client |
| 6 | Address, publisher and licence terms of the dataset copy `himadri07/ciciot2023` on Kaggle, and how it was sampled from the full release | The copy is named in the notebook only | Students |
| 7 | Terms of use of the original dataset and the citation its authors request | To be checked on the page of the institute [2] | Students |
| 8 | Evidence of the training platform: the executed notebook with its outputs, the kind of graphics processor and the total duration | The installed bundle records a Kaggle session. If the report names Google Colab, the output of a Colab run must be kept | Students |
| 9 | Minimum hardware and memory use of the running application | Not measured; Table 6.3 lists only the machine that was used | Students, by measurement |
| 10 | Confirmation by the client of the two page deviations: merged Detection and History page; model performance on the evaluation page instead of the dashboard | Requirements 5.3 and 5.6 in `docs/requirements-traceability.md` | Client |
| 11 | Licence of the project repository | The folder contains no licence file | Project lead |
| 12 | Licence terms of Npcap for the intended use in the college | Not examined | Students |
| 13 | Which version of the project is submitted | The report describes the state of 13 December 2026; the application has changed since (Table C.2, item 5) | Project lead |

## C.3 Work that remains to be done

**Table C.2** Open work

| No. | Task | Reason |
|---|---|---|
| 1 | Read every cited paper in full and adjust Chapter 4 where necessary | Only abstracts and publisher pages were consulted for the report |
| 2 | Check reference [19] against the paper: two indexes give different author orders and two digital object identifiers that differ in one digit. Check the page range of reference [18] | Bibliographic accuracy |
| 3 | Decide on the validation in an authorised IIoT test network: carry it out, or state its absence as a limitation in the report and in the viva | Requirement 11.4 of the client |
| 4 | Repeat the comparison of the live extractor with the published dataset files using the present code, and on more than one capture file | The stored result predates later corrections (Section 13.9) |
| 5 | Update Chapters 16 to 18 and retake the screenshots | The pages have changed since 13 December 2026: one workspace per account, dashboard periods up to a month, time ranges on the monitoring page, device profiles, learning-period records left out of the dashboard, and isolated anomalies shown apart from suspected attacks (Section B.13) |
| 6 | Take the new screenshots with an empty database | The present screenshots show the test data of the developers, among them a private network address of the development computer and addresses of internet hosts |
| 7 | Correct the About page or mention the defect | Section 15.2 |
| 8 | Run the application once on Linux if the report claims Linux support as tested | Not executed for the report |
| 9 | Follow the college's rules on writing in the students' own words and run the similarity check it prescribes | Academic integrity rules of the institution |
| 10 | Renumber the references in the order of first citation if the college requires strict IEEE numbering | Section 25.1 |
