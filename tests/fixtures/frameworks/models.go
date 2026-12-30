package models

type Rider struct {
	gorm.Model
	Name        string `gorm:"size:100"`
	Phone       string `gorm:"uniqueIndex"`
	UpiID       string
	Rating      float64
}
