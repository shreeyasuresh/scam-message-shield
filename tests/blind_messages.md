# Demo messages and results

| # | Message | Expected | Predicted | Risk | OK |
|---|---|---|---|---|---|
| 1 | Dear user, your Aadhaar-linked bank account is on hold. Click https://... | scam | scam | 90 | yes |
| 2 | Get Rs 2 lakh loan today with zero documents. Send Rs 1,800 insurance ... | scam | scam | 66 | yes |
| 3 | Congratulations! You are the winner of Rs 10 lakh Tata Lucky Draw. Sen... | scam | scam | 81 | yes |
| 4 | Hello, this is customer care. Please install QuickSupport app so I can... | scam | scam | 65 | yes |
| 5 | CBI notice: a case is registered against your SIM. Join video call now... | scam | suspicious | 59 | **NO** |
| 6 | Your Amazon Prime has expired. Pay Rs 1 now at http://amzn-prime-renew... | scam | suspicious | 50 | **NO** |
| 7 | Rs 4,500 debited from A/c XX7788 at Reliance Fresh on 08-Dec. Avl bal ... | safe | safe | 3 | yes |
| 8 | Your SBI Life premium of Rs 6,000 is due on 18-Dec. Pay on the officia... | safe | safe | 6 | yes |
| 9 | Your OTP is 874512 for logging in to PhonePe. Do not share it with any... | safe | safe | 5 | yes |
| 10 | Hi bro, reached home. Will call you in the morning. | safe | safe | 1 | yes |
| 11 | Your Domino's order is on the way. Track it in the Domino's app. | safe | safe | 3 | yes |
| 12 | Please visit https://bit.ly/3abcXYZ to see the photos from the trip. | suspicious | suspicious | 32 | yes |

3-class accuracy: 10/12 (83%). Binary (safe vs not-safe): 12/12 (100%).
