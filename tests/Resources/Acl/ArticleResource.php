<?php declare(strict_types=1);

namespace Tests\Resources\Acl;

use Nette\Security\Resource;


class ArticleResource implements Resource
{
	public function getResourceId(): string
	{
		return self::class;
	}
}
